"""Host-only adapters from the existing Stage18U export to a tethered IPSW.

No firmware patch offsets are introduced here. The existing port owns patches;
this module verifies its receipts, removes old personalized envelopes and packs.
"""
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import plistlib
import shutil
import struct
import zipfile

TARGET = {'bdid': 4, 'board': 'n71ap', 'build': '20C65', 'cpid': 0x8000,
          'product': 'iPhone8,1', 'version': '16.2'}
ROLES = {'kernel': ('kernel', b'krnl'), 'devicetree': ('devicetree', b'dtre'),
         'trustcache': ('trustcache', b'trst'), 'sep': ('sep', b'sepi')}


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(block)
    return {'size': Path(path).stat().st_size, 'sha256': h.hexdigest()}


def relative(name):
    if not isinstance(name, str) or not name or '\\' in name or '\x00' in name:
        raise ValueError('invalid relative filename')
    p = PurePosixPath(name)
    if p.is_absolute() or '..' in p.parts:
        raise ValueError('unsafe relative filename')
    return p.as_posix()


def checked_file(directory, name, record):
    path = Path(directory) / relative(name)
    if path.is_symlink() or not path.resolve(strict=True).is_relative_to(Path(directory).resolve()):
        raise ValueError('input escapes candidate directory')
    actual = digest(path)
    if any(actual[k] != record[k] for k in ('size', 'sha256')):
        raise ValueError('receipt mismatch: ' + name)
    return path


def load_candidate(directory, *, include_root=True):
    directory = Path(directory)
    receipt = json.loads((directory / 'receipt.json').read_bytes())
    if (receipt.get('schema') != 'surrealra1n.n71.stage18u-userspace/v1'
            or receipt.get('target') != TARGET or receipt.get('profile') != '18u'):
        raise ValueError('expected the existing N71AP 20C65 Stage18U export')
    files = receipt['files']
    checked_file(directory, 'dependencies.json', files['dependencies.json'])
    checked_file(directory, 'install-contract.json', files['install-contract.json'])
    dependencies = json.loads((directory / 'dependencies.json').read_bytes())
    contract = json.loads((directory / 'install-contract.json').read_bytes())
    if contract.get('system_payload_sequence') not in (['rootfs.tar.gz', 'runtime-overlay.tar.gz'], ['rootfs.tar.gz', 'runtime-overlay.tar.gz', 'launchd-signature-overlay.tar.gz']):
        raise ValueError('missing system/runtime layer sequence')
    selected = {}
    for role in ROLES:
        row = dependencies['boot_files'][role]
        selected[role] = checked_file(directory, row['file'], row)
    if include_root:
        for name in contract['system_payload_sequence']:
            selected[name] = checked_file(directory, name, files[name])
    return receipt, dependencies, selected


def system_layers(directory, inputs):
    sequence = json.loads((Path(directory) / 'install-contract.json').read_text())['system_payload_sequence']
    return [inputs[name] for name in sequence]


def der_item(data, offset=0):
    start = offset
    if offset + 2 > len(data):
        raise ValueError('truncated DER')
    tag, length = data[offset:offset + 2]
    offset += 2
    if length & 128:
        count = length & 127
        if not count or count > 8 or offset + count > len(data):
            raise ValueError('invalid DER length')
        length = int.from_bytes(data[offset:offset + count], 'big')
        offset += count
    end = offset + length
    if end > len(data):
        raise ValueError('DER payload truncated')
    return tag, data[offset:end], data[start:end], end


def der(tag, body):
    size = len(body)
    length = bytes([size]) if size < 128 else size.to_bytes((size.bit_length() + 7) // 8, 'big')
    if size >= 128:
        length = bytes([128 | len(length)]) + length
    return bytes([tag]) + length + body


def fields(data):
    result, position = [], 0
    while position < len(data):
        item = der_item(data, position)
        result.append(item)
        position = item[3]
    return result


def im4p(data, expected=None):
    tag, body, encoded, end = der_item(data)
    if tag != 0x30 or end != len(data):
        raise ValueError('expected a single IMG4/IM4P DER sequence')
    items = fields(body)
    if not items or items[0][0] != 0x16:
        raise ValueError('missing IMG4 magic')
    if items[0][1] == b'IMG4':
        if len(items) < 2:
            raise ValueError('IMG4 lacks payload')
        return im4p(items[1][2], expected)
    if (items[0][1] != b'IM4P' or len(items) < 4 or items[1][0] != 0x16
            or len(items[1][1]) != 4 or items[3][0] != 4):
        raise ValueError('invalid IM4P structure')
    if expected is not None and items[1][1] != expected:
        raise ValueError('unexpected IM4P tag: ' + repr(items[1][1]))
    return encoded, items


def normalize(data, kind):
    _, items = im4p(data)
    original = items[1][1]
    allowed = {b'krnl': {b'krnl', b'rkrn'}, b'dtre': {b'dtre', b'rdtr'},
               b'trst': {b'trst', b'rtsc'}, b'sepi': {b'sepi', b'rsep'}}
    if original not in allowed[kind]:
        raise ValueError('cannot convert IM4P tag: ' + repr(original))
    encoded = der(0x30, b''.join(der(0x16, kind) if i == 1 else item[2]
                               for i, item in enumerate(items)))
    _, result = im4p(encoded, kind)
    if result[3][1] != items[3][1]:
        raise ValueError('normalization changed firmware payload bytes')
    return encoded, original.decode()


def export_components(candidate, output):
    receipt, dependencies, inputs = load_candidate(candidate, include_root=False)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    records = {}
    for role, (_, kind) in ROLES.items():
        normalized, old_tag = normalize(inputs[role].read_bytes(), kind)
        path = output / (role + '.im4p')
        path.write_bytes(normalized)
        records[role] = dict(digest(path), file=path.name, tag=kind.decode(),
                             source_tag=old_tag, personalized_ticket_removed=True)
    # Use the effective boot trust, which includes the separately installed camera/TH1
    # hashes; source_trustcache alone has a smaller historical entry set.
    _, entries = im4p((output / 'trustcache.im4p').read_bytes(), b'trst')
    raw = entries[3][1]
    if len(raw) < 24:
        raise ValueError('short trustcache')
    version, _, count = struct.unpack_from('<I16sI', raw)
    if version != 2 or len(raw) != 24 + 24 * count:
        raise ValueError('expected complete v2 trustcache')
    trusted = {raw[i:i + 20].hex() for i in range(24, len(raw), 24)}
    required = set(dependencies['trust_contents']['trustcache']['required_cdhashes'])
    if not required <= trusted:
        raise ValueError('existing patched cache CDHashes missing from effective trustcache')
    report = {'target': TARGET, 'source_profile': '18u', 'components': records,
              'trust_entries': count, 'required_cdhashes': sorted(required),
              'payload_bytes_preserved': True, 'restore_verified': False, 'device_modified': False}
    (output / 'components.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def native_manifest(data):
    manifest = plistlib.loads(data)
    if manifest.get('SupportedProductTypes') != ['iPhone8,1'] or manifest.get('ProductVersion') != '15.8.8' or manifest.get('ProductBuildVersion') != '19H422':
        raise ValueError('restore skeleton must be original iPhone8,1 15.8.8 / 19H422')
    identities = [i for i in manifest['BuildIdentities']
                  if i.get('Info', {}).get('DeviceClass') == 'n71ap'
                  and i['Info'].get('RestoreBehavior') == 'Erase']
    if len(identities) != 1:
        raise ValueError('expected one N71AP erase identity')
    identity = identities[0]
    integer = lambda value: int(value, 0) if isinstance(value, str) else int(value)
    if integer(identity['ApChipID']) != TARGET['cpid'] or integer(identity['ApBoardID']) != TARGET['bdid']:
        raise ValueError('wrong N71AP identity chip/board')
    return manifest, identity


def component_paths(identity):
    names = {'rootfs': 'OS', 'kernel': 'KernelCache', 'devicetree': 'RestoreDeviceTree',
             'trustcache': 'StaticTrustCache', 'sep': 'SEP', 'ramdisk': 'RestoreRamDisk',
             'restore_trustcache': 'RestoreTrustCache', 'iboot': 'iBoot'}
    paths = {role: relative(identity['Manifest'][key]['Info']['Path']) for role, key in names.items()}
    if len(set(paths.values())) != len(paths):
        raise ValueError('replacement components alias unexpectedly')
    for alias, role in [('RestoreKernelCache', 'kernel'), ('RestoreSEP', 'sep')]:
        if relative(identity['Manifest'][alias]['Info']['Path']) != paths[role]:
            raise ValueError('unhandled restore component alias: ' + alias)
    return paths


def pack_ipsw(native, artifacts, output, *, system_partition_mib):
    """Stream unchanged native members and prepared replacements into a ZIP64 IPSW.

    Original signing digest metadata is deliberately preserved, as in the SE
    tethered builder. Actual replacement SHA256 values are in the sidecar receipt.
    This does not generate Apple signatures or claim stock restore acceptance.
    """
    if not isinstance(system_partition_mib, int) or system_partition_mib < 7144:
        raise ValueError('system partition size must cover the original minimum')
    output = Path(output)
    if output.exists() or output.with_suffix('.receipt.json').exists():
        raise FileExistsError(output)
    with zipfile.ZipFile(native) as source:
        names = source.namelist()
        if len(names) != len(set(names)):
            raise ValueError('duplicate native IPSW members')
        for name in names:
            relative(name)
        manifest, identity = native_manifest(source.read('BuildManifest.plist'))
        paths = component_paths(identity)
        if set(artifacts) != set(paths):
            raise ValueError('incomplete replacement component set')
        if not set(paths.values()) <= set(names):
            raise ValueError('native IPSW is missing replacement targets')
        tags = {'kernel': b'krnl', 'devicetree': b'dtre', 'trustcache': b'trst',
                'sep': b'sepi', 'iboot': b'ibot', 'ramdisk': b'rdsk', 'restore_trustcache': b'rtsc'}
        records = {}
        for role, file in artifacts.items():
            file = Path(file)
            if role in tags:
                encoded, _ = im4p(file.read_bytes(), tags[role])
                if encoded != file.read_bytes():
                    raise ValueError('personalized IMG4 is not a restore IM4P: ' + role)
            records[role] = dict(digest(file), member=paths[role])
        manifest = copy.deepcopy(manifest)
        manifest['ProductVersion'], manifest['ProductBuildVersion'] = '16.2', '20C65'
        manifest['BuildIdentities'] = [copy.deepcopy(identity)]
        manifest['BuildIdentities'][0]['Info']['BuildNumber'] = '20C65'
        manifest['BuildIdentities'][0]['Info']['MinimumSystemPartition'] = system_partition_mib
        restore = plistlib.loads(source.read('Restore.plist'))
        restore['ProductVersion'], restore['ProductBuildVersion'] = '16.2', '20C65'
        replacements = {paths[k]: Path(v) for k, v in artifacts.items()}
        metadata = {'BuildManifest.plist': plistlib.dumps(manifest, sort_keys=False),
                    'Restore.plist': plistlib.dumps(restore, sort_keys=False)}
        # Exclusive creation prevents a failed build from clobbering another IPSW.
        created = False
        try:
            exclusive = output.open('xb')
            created = True
            with exclusive, zipfile.ZipFile(exclusive, 'w', compression=zipfile.ZIP_STORED, allowZip64=True) as dest:
                for original in source.infolist():
                    name = original.filename
                    if name in metadata:
                        dest.writestr(name, metadata[name])
                        continue
                    with (replacements[name].open('rb') if name in replacements else source.open(original)) as src:
                        info = copy.copy(original)
                        info.compress_type = zipfile.ZIP_STORED
                        info.file_size = replacements[name].stat().st_size if name in replacements else original.file_size
                        with dest.open(info, 'w', force_zip64=True) as target:
                            shutil.copyfileobj(src, target, 4 * 1024 * 1024)
            with zipfile.ZipFile(output) as check:
                if check.testzip() is not None:
                    raise ValueError('custom IPSW CRC verification failed')
                for role, record in records.items():
                    h = hashlib.sha256()
                    with check.open(record['member']) as stream:
                        for block in iter(lambda: stream.read(4 * 1024 * 1024), b''):
                            h.update(block)
                    if h.hexdigest() != record['sha256']:
                        raise ValueError('custom IPSW component readback mismatch: ' + role)
        except BaseException:
            if created:
                output.unlink(missing_ok=True)
            raise
    report = {'target': TARGET, 'components': records, 'output': digest(output),
              'format': 'experimental tethered restore IPSW', 'zip_crc_verified': True,
              'stock_signing_digest_metadata_preserved': True, 'apple_signature_generated': False,
              'restore_verified': False, 'device_modified': False,
              'runtime_layer_contains_same_device_ssh_hostkey': True}
    with output.with_suffix('.receipt.json').open('x') as receipt_file:
        json.dump(report, receipt_file, indent=2)
        receipt_file.write('\n')
    return report
