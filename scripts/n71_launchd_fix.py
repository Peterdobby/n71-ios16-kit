"""Verify the repaired launchd cache, signature, overlay and trust data."""
import hashlib
import struct
import json
import tarfile
from pathlib import Path
from n71_restore_package import load_candidate,checked_file,im4p
CACHE="System/Library/xpc/launchd.plist"
SIGNATURE=CACHE+".sig"
OVERLAY="launchd-signature-overlay.tar.gz"
MANIFEST="launchd-signature-fix.json"

def code_directories(signature, offset=0):
    if offset < 0 or offset + 8 > len(signature):
        raise ValueError('truncated signature')
    magic, length = struct.unpack_from('>II', signature, offset)
    if length < 8 or offset + length > len(signature):
        raise ValueError('invalid signature bounds')
    if magic == 0xfade0c02:
        yield signature[offset:offset + length]
    elif magic in (0xfade0cc0, 0xfade0cc1):
        count = struct.unpack_from('>I', signature, offset + 8)[0]
        if count > 128 or 12 + count * 8 > length:
            raise ValueError('invalid SuperBlob index')
        for n in range(count):
            _, position = struct.unpack_from('>II', signature, offset + 12 + n * 8)
            if position < 12 + count * 8 or position + 8 > length:
                raise ValueError('signature child outside SuperBlob')
            child_length = struct.unpack_from('>I', signature, offset + position + 4)[0]
            if position + child_length > length:
                raise ValueError('signature child crosses SuperBlob')
            yield from code_directories(signature, offset + position)


def verify_detached(data, signature, *, strict=True):
    result = []
    for cd in code_directories(signature):
        if len(cd) < 44:
            raise ValueError('short CodeDirectory')
        version, flags, offset, ident, special, count, limit = struct.unpack_from('>7I', cd, 8)
        size, kind, platform, shift = struct.unpack_from('>4B', cd, 36)
        if version >= 0x20300:
            if len(cd) < 64:
                raise ValueError('short extended CodeDirectory')
            limit = struct.unpack_from('>Q', cd, 56)[0] or limit
        algorithm = {1: hashlib.sha1, 2: hashlib.sha256}.get(kind)
        if algorithm is None or size != algorithm().digest_size or shift > 20:
            raise ValueError('unsupported detached signature hashing')
        page = (1 << shift) if shift else len(data)
        expected_count = (limit + page - 1) // page if page else 0
        if offset < special * size or offset + count * size > len(cd) or count != expected_count:
            raise ValueError('CodeDirectory slot geometry invalid')
        invalid = [i for i in range(count) if algorithm(data[i*page:min((i+1)*page, limit)]).digest() != cd[offset+i*size:offset+(i+1)*size]]
        result.append({'hash_type': kind, 'cdhash': algorithm(cd).hexdigest()[:40],
                       'page_size': page, 'pages': count, 'invalid_pages': invalid,
                       'code_limit': limit, 'file_size': len(data), 'flags': flags})
    if not result or not any(r['hash_type'] == 2 for r in result):
        raise ValueError('detached signature needs a SHA-256 CodeDirectory')
    if strict and any(r['invalid_pages'] or r['code_limit'] != len(data) for r in result):
        raise ValueError('launchd.plist and detached signature do not match')
    return result


def validate_package(candidate):
    candidate = Path(candidate)
    receipt, dependencies, inputs = load_candidate(candidate)
    if MANIFEST not in receipt['files']:
        raise ValueError('The payload is missing the verified launchd signature repair.')
    manifest = json.loads(checked_file(candidate, MANIFEST, receipt['files'][MANIFEST]).read_text())
    cache = checked_file(candidate, manifest['after_files'][CACHE]['file'], manifest['after_files'][CACHE])
    signature = checked_file(candidate, manifest['after_files'][SIGNATURE]['file'], manifest['after_files'][SIGNATURE])
    result = verify_detached(cache.read_bytes(), signature.read_bytes())
    from build_trustcache_stage18s import parse_trust
    _, parts = im4p(inputs['trustcache'].read_bytes())
    entries = set(parse_trust(parts[3][1]))
    if not all(bytes.fromhex(r['cdhash']) + bytes((r['hash_type'],0,0,0)) in entries for r in result + manifest.get('extra_trust', [])):
        raise ValueError('repaired launchd signature missing from effective trustcache')
    checked_file(candidate, OVERLAY, manifest['overlay'])
    with tarfile.open(candidate / OVERLAY) as archive:
        actual = {e.name: archive.extractfile(e).read() for e in archive if e.isfile()}
    expected = {name: checked_file(candidate,row['file'],row).read_bytes() for name,row in manifest['after_files'].items()}
    if actual != expected:
        raise ValueError('repair overlay differs from validated cache/signature pair')
    return {'candidate': str(candidate), 'manifest': manifest, 'signature_verified': True,
            'trust_verified': True, 'device_modified': False}
