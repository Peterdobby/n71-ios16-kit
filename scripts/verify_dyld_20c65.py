#!/usr/bin/env python3
"""Verify iOS 16.2 ARM64 dyld cache structure and embedded page digests offline."""

import argparse
from contextlib import ExitStack, contextmanager
import hashlib
import json
import mmap
from pathlib import Path
import re
import struct
import sys
from uuid import UUID


CACHE_NAME = "dyld_shared_cache_arm64"
CACHE_MAGIC = b"dyld_v1   arm64\0"
PAGE_SIZE = 16 * 1024
HASH_SIZE = 32
CD_HEADER_SIZE = 88
# The 20C65 cache uses the primary directory, empty requirements and a CMS wrapper.
BLOB_MAGICS = {0: 0xfade0c02, 2: 0xfade0c01, 0x10000: 0xfade0b01}


@contextmanager
def map_readonly(path):
    with path.open("rb") as stream:
        if not stream.read(1):
            raise ValueError(f"{path}: empty file")
        with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as mapped:
            yield mapped


def header_uuid(data):
    if len(data) < 0x1a0 or data[:16] != CACHE_MAGIC:
        raise ValueError("expected a complete ARM64 dyld cache header")
    if struct.unpack_from("<I", data, 0xd8)[0] != 2:
        raise ValueError("expected an iOS dyld cache")
    return str(UUID(bytes=bytes(data[0x58:0x68])))


def signature_blobs(data):
    header_uuid(data)
    offset, length = struct.unpack_from("<QQ", data, 0x28)
    if (not PAGE_SIZE <= offset <= len(data) - PAGE_SIZE
            or offset % PAGE_SIZE or length != len(data) - offset):
        raise ValueError("invalid signature bounds")
    magic, total, count = struct.unpack_from(">III", data, offset)
    index_end = 12 + count * 8
    if (magic != 0xfade0cc0 or count != len(BLOB_MAGICS)
            or total < index_end or length != ((total + PAGE_SIZE - 1) // PAGE_SIZE) * PAGE_SIZE):
        raise ValueError("invalid signature SuperBlob")

    entries = {}
    extents = []
    for index in range(count):
        slot, position = struct.unpack_from(">II", data, offset + 12 + index * 8)
        if slot in entries or not index_end <= position <= total - 8:
            raise ValueError("invalid or duplicate signature blob index")
        start = offset + position
        blob_magic, size = struct.unpack_from(">II", data, start)
        end = start + size
        if size < 8 or end > offset + total:
            raise ValueError("invalid signature blob bounds")
        if BLOB_MAGICS.get(slot) != blob_magic:
            raise ValueError(f"unsupported signature slot or blob magic at slot {slot:#x}")
        extents.append((start, end))
        entries[slot] = (start, data[start:end])
    previous_end = offset + index_end
    for start, end in sorted(extents):
        if start < previous_end:
            raise ValueError("overlapping signature blobs")
        previous_end = end
    if any(data[offset + total:]):
        raise ValueError("nonzero bytes after signature SuperBlob")
    return offset, length, entries


def code_directory(data):
    signature_offset, signature_size, entries = signature_blobs(data)
    position, directory = entries[0]
    if len(directory) < CD_HEADER_SIZE:
        raise ValueError("truncated CodeDirectory")
    version, flags, hash_offset, ident_offset, special, count, limit = struct.unpack_from(
        ">7I", directory, 8
    )
    hash_size, hash_type, _, page_shift = struct.unpack_from(">4B", directory, 36)
    spare, scatter, team, spare3, limit64, exec_base, exec_limit, _ = struct.unpack_from(
        ">4I4Q", directory, 40
    )
    if (version, hash_size, hash_type, page_shift, special) != (0x20400, HASH_SIZE, 2, 14, 2):
        raise ValueError("unsupported 20C65 CodeDirectory geometry")
    if any((spare, scatter, team, spare3, limit64)):
        raise ValueError("unsupported extended CodeDirectory fields")
    special_start = hash_offset - special * HASH_SIZE
    if (limit != signature_offset or count * PAGE_SIZE != limit
            or hash_offset + count * HASH_SIZE != len(directory)
            or exec_base + exec_limit > limit
            or not CD_HEADER_SIZE <= ident_offset < special_start
            or directory.find(b"\0", ident_offset, special_start) <= ident_offset):
        raise ValueError("invalid CodeDirectory bounds")

    requirements = entries[2][1]
    if len(requirements) != 12 or struct.unpack_from(">I", requirements, 8)[0] != 0:
        raise ValueError("unsupported requirements blob")
    if (directory[special_start:hash_offset - HASH_SIZE] != hashlib.sha256(requirements).digest()
            or any(directory[hash_offset - HASH_SIZE:hash_offset])):
        raise ValueError("CodeDirectory special slots do not match the cache signature")

    digest = hashlib.sha256(directory).hexdigest()
    return directory, {
        "signature_offset": signature_offset, "signature_size": signature_size,
        "directory_offset": position, "directory_size": len(directory),
        "version": hex(version), "flags": flags, "hash_type": "SHA-256",
        "code_slots": count, "page_size": PAGE_SIZE, "hash_offset": hash_offset,
        "directory_sha256": digest, "cdhash": digest[:40],
        "cms_payload_size": len(entries[0x10000][1]) - 8,
    }


def mappings(data, signed_end):
    offset, count = struct.unpack_from("<II", data, 0x10)
    if offset < 0x1a0 or not 0 < count <= (signed_end - offset) // 32:
        raise ValueError("invalid cache mapping table")
    rows = [struct.unpack_from("<QQQII", data, offset + 32 * i) for i in range(count)]
    for vm, size, file_offset, maximum, initial in rows:
        if (not size or any(value % PAGE_SIZE for value in (vm, size, file_offset))
                or file_offset + size > signed_end or vm + size > 1 << 64
                or maximum & ~7 or initial & ~maximum):
            raise ValueError("invalid cache mapping")
    for column in (0, 2):
        end = 0
        for row in sorted(rows, key=lambda item: item[column]):
            if row[column] < end:
                raise ValueError("overlapping cache mappings")
            end = row[column] + row[1]
    return rows


def subcache_entries(main, signed_end):
    offset, count = struct.unpack_from("<II", main, 0x188)
    mapping_offset, mapping_count = struct.unpack_from("<II", main, 0x10)
    if (not 0 < count <= 100
            or not mapping_offset + mapping_count * 32 <= offset <= signed_end - count * 56):
        raise ValueError("invalid 20C65 subcache index")
    entries = {}
    used_uuids = {header_uuid(main), str(UUID(int=0))}
    previous_vm = 0
    for index in range(count):
        raw_uuid, vm_offset, raw_suffix = struct.unpack_from("<16sQ32s", main, offset + index * 56)
        suffix, separator, padding = raw_suffix.partition(b"\0")
        if (not separator or any(padding)
                or not re.fullmatch(rb"\.[0-9]{2}(?:\.dylddata|\.dyldlinkedit)?", suffix)):
            raise ValueError("invalid subcache filename suffix")
        suffix = suffix.decode("ascii")
        uuid = str(UUID(bytes=raw_uuid))
        if suffix in entries or uuid in used_uuids or vm_offset <= previous_vm or vm_offset % PAGE_SIZE:
            raise ValueError(f"invalid or duplicate subcache index entry for {suffix}")
        entries[suffix] = (uuid, vm_offset)
        used_uuids.add(uuid)
        previous_vm = vm_offset

    symbols = UUID(bytes=bytes(main[0x190:0x1a0]))
    if symbols.int:
        if str(symbols) in used_uuids:
            raise ValueError("duplicate symbols UUID")
        entries[".symbols"] = (str(symbols), None)
    return entries


def slots(data, directory, meta):
    page_size = meta["page_size"]
    for index in range(meta["code_slots"]):
        start = index * page_size
        slot = meta["hash_offset"] + index * HASH_SIZE
        yield hashlib.sha256(data[start:start + page_size]).digest(), directory[slot:slot + HASH_SIZE]


def invalid_pages(data, directory, meta):
    return [i for i, (actual, stored) in enumerate(slots(data, directory, meta)) if actual != stored]


def inspect(data):
    uuid = header_uuid(data)
    directory, meta = code_directory(data)
    cache_maps = mappings(data, meta["signature_offset"])
    return uuid, directory, meta, cache_maps


def verify_cache_set(folder):
    main_path = folder / CACHE_NAME
    with map_readonly(main_path) as data:
        uuid, directory, meta, cache_maps = inspect(data)
        entries = subcache_entries(data, meta["signature_offset"])
        base, = struct.unpack_from("<Q", data, 0xe0)
        if not base or cache_maps[0][0] != base or cache_maps[0][2] != 0:
            raise ValueError("main cache mapping disagrees with the shared region")
        files = {main_path.name: {**meta, "uuid": uuid, "invalid_pages": invalid_pages(data, directory, meta)}}

    last_vm_end = max(vm + size for vm, size, *_ in cache_maps)
    for suffix, (expected_uuid, vm_offset) in entries.items():
        path = folder / (CACHE_NAME + suffix)
        with map_readonly(path) as data:
            try:
                uuid, directory, meta, cache_maps = inspect(data)
                if expected_uuid != uuid:
                    raise ValueError("UUID disagrees with the main cache")
                if vm_offset is not None:
                    first_vm, _, first_file_offset, *_ = cache_maps[0]
                    if first_vm != base + vm_offset or first_file_offset or first_vm < last_vm_end:
                        raise ValueError("mapping disagrees with the main cache")
                    last_vm_end = max(vm + size for vm, size, *_ in cache_maps)
                invalid = invalid_pages(data, directory, meta)
            except ValueError as error:
                raise ValueError(f"{path.name}: {error}") from error
            files[path.name] = {**meta, "uuid": uuid, "invalid_pages": invalid}

    failures = sum(len(row["invalid_pages"]) for row in files.values())
    return {
        "files": files,
        "files_checked": len(files),
        "pages_checked": sum(row["code_slots"] for row in files.values()),
        "invalid_pages": failures,
        "page_integrity_ok": failures == 0,
        "platform_trust_verified": False,
    }


def compare(before, after):
    before_uuid, orig_cd, orig, _ = inspect(before)
    after_uuid, next_cd, current, cache_maps = inspect(after)
    if len(before) != len(after) or before_uuid != after_uuid:
        raise ValueError("subcache size or UUID changed")
    if orig["signature_offset"] != current["signature_offset"]:
        raise ValueError("subcache signed extent changed")

    result = {
        "original": orig, "deployed": current, "code_directory_identical": orig_cd == next_cd,
        "original_invalid_pages": [], "deployed_invalid_pages": [],
        "changed_code_pages": [], "changed_signature_bytes": 0, "changed_digest_slots": [],
    }
    for i, ((old_hash, old_slot), (new_hash, new_slot)) in enumerate(
            zip(slots(before, orig_cd, orig), slots(after, next_cd, current))):
        if old_hash != old_slot:
            result["original_invalid_pages"].append(i)
        if new_hash != new_slot:
            result["deployed_invalid_pages"].append(i)
        if old_slot != new_slot:
            result["changed_digest_slots"].append(i)
        if old_hash == new_hash:
            continue
        pos = i * PAGE_SIZE
        # Some signed pages, including symbols data, are outside the mapped segments.
        vm, executable = next(
            ((hex(vm + pos - file_offset), bool(initial & 4))
             for vm, size, file_offset, _, initial in cache_maps if file_offset <= pos < file_offset + size),
            (None, False),
        )
        result["changed_code_pages"].append({
            "file_offset": hex(pos), "vmaddr": vm, "executable": executable, "slot": i,
            "slot_file_offset": hex(current["directory_offset"] + current["hash_offset"] + i * HASH_SIZE),
            "original_page_sha256": old_hash.hex(), "original_stored_page_sha256": old_slot.hex(),
            "deployed_page_sha256": new_hash.hex(), "stored_page_sha256": new_slot.hex(),
            "valid": new_hash == new_slot,
        })
    boundary = current["signature_offset"]
    result["changed_signature_bytes"] = sum(a != b for a, b in zip(before[boundary:], after[boundary:]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Exit status 0: pages match embedded digests. 1: page mismatch. "
        "2: invalid arguments, unavailable files or unsupported/malformed structure. "
        "The tool does not authenticate platform trust."
    ))
    commands = parser.add_subparsers(dest="command", required=True)
    verify = commands.add_parser("verify", help="verify the entire cache set named by the main header")
    verify.add_argument("folder", type=Path)
    diff = commands.add_parser("compare", help="verify and compare two versions of the same cache file")
    diff.add_argument("before", type=Path)
    diff.add_argument("after", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "verify":
            result = verify_cache_set(args.folder)
        else:
            with ExitStack() as resources:
                before = resources.enter_context(map_readonly(args.before))
                after = resources.enter_context(map_readonly(args.after))
                result = compare(before, after)
            result["page_integrity_ok"] = not (result["original_invalid_pages"] or result["deployed_invalid_pages"])
            result["platform_trust_verified"] = False
    except (OSError, ValueError) as error:
        parser.exit(2, f"{parser.prog}: {error}\n")
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0 if result["page_integrity_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
