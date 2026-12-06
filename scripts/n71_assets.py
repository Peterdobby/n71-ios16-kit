"""Offline N71 assets for surrealra1n's SSHRD + Preboot + iBEC -l path."""
import base64
import hashlib
import json
from pathlib import Path
import plistlib
import shutil
import subprocess
import tempfile
import urllib.request
import zipfile

from firmware_audit import ROOT, run, write_json
from n71_restore_package import digest, relative, normalize, export_components
from build_diagnostics import make_overlay
from n71_boot_policy import nand_bootargs, validate_nand_policy

UPSTREAM_REV = '28c7e2a94219858ecf5a5e216d511e95142a1158'
UPSTREAM_URL = f'https://github.com/pwnerblu/surrealra1n/blob/{UPSTREAM_REV}/surrealra1n.sh'
BASE = json.loads((ROOT / 'sources/n71-base-15.8.8.json').read_text())
BASE_VERSION, BASE_BUILD = BASE['version'], BASE['build']
ASSETS = ROOT / 'work/assets'
CANDIDATE = ROOT / 'work/candidate'
NATIVE = ROOT / 'firmware' / BASE['filename']
DIAG_ARGS = 'rd=md0 -v debug=0x2014e wdt=-1 amfi=0xff cs_enforcement_disable=1'


def base_manifest(data):
    manifest = plistlib.loads(data)
    if (manifest.get('SupportedProductTypes'), manifest.get('ProductVersion'), manifest.get('ProductBuildVersion')) != ([BASE['product']], BASE_VERSION, BASE_BUILD):
        raise ValueError('base firmware must be iPhone8,1 15.8.8/19H422')
    identities = [row for row in manifest['BuildIdentities'] if row.get('Info', {}).get('DeviceClass') == BASE['board'] and row['Info'].get('RestoreBehavior') == 'Erase']
    if len(identities) != 1:
        raise ValueError('expected unique N71AP Erase identity')
    row = identities[0]
    integer = lambda value: int(value, 0) if isinstance(value, str) else int(value)
    if (integer(row['ApChipID']), integer(row['ApBoardID'])) != (BASE['cpid'], BASE['bdid']):
        raise ValueError('base firmware chip/board mismatch')
    return manifest, row


def verify_base(native):
    actual = digest(native)
    if actual != {'size': BASE['size'], 'sha256': BASE['sha256']}:
        raise ValueError('15.8.8 IPSW size/SHA-256 mismatch')
    with zipfile.ZipFile(native) as archive:
        base_manifest(archive.read('BuildManifest.plist'))
    return actual


def fetch_base(destination=NATIVE):
    destination = Path(destination)
    if destination.exists():
        return dict(verify_base(destination), path=str(destination), reused=True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    partial = destination.with_suffix(destination.suffix + '.part')
    if not partial.exists() or partial.stat().st_size != BASE['size']:
        print('Downloading iPhone 6s iOS 15.8.8 from Apple CDN (resumable, approximately 5.27 GB)...', flush=True)
        subprocess.run(['curl', '--fail', '--location', '--retry', '3', '--continue-at', '-', '--output', str(partial), BASE['url']], check=True)
    actual = verify_base(partial)
    partial.rename(destination)
    write_json(destination.with_suffix('.download.json'), dict(BASE, output=actual))
    return dict(actual, path=str(destination), reused=False)


def verify_base_profile(report):
    if report.get('base_system') != {'version': BASE_VERSION, 'build': BASE_BUILD, 'board': BASE['board']}:
        raise ValueError('Boot assets are not 15.8.8/19H422. Rebuild them; old 15.6 assets cannot be reused.')


def setup():
    from fetch_tools import main as fetch
    fetch()
    row = json.loads((ROOT / 'sources/iboot-localboot-tool.json').read_text())
    dest = ROOT / row['local_path']
    if not dest.exists() or digest(dest)['sha256'] != row['sha256']:
        req = urllib.request.Request(f'https://api.github.com/repos/{row["repo"]}/git/blobs/{row["git_blob_sha"]}', headers={'User-Agent': 'n71-mini4'})
        obj = json.loads(urllib.request.urlopen(req, timeout=45).read())
        data = base64.b64decode(obj['content'])
        if hashlib.sha256(data).hexdigest() != row['sha256']:
            raise ValueError('localboot patcher checksum mismatch')
        dest.write_bytes(data)
        dest.chmod(0o755)
    reference = ROOT / 'sources/surreal-mini4-reference'
    reference.mkdir(exist_ok=True)
    for name in ('surrealra1n.sh', 'LICENSE', 'NOTICE'):
        url = f'https://raw.githubusercontent.com/pwnerblu/surrealra1n/{UPSTREAM_REV}/{name}'
        data = urllib.request.urlopen(url, timeout=45).read()
        (reference / name).write_bytes(data)
    text = (reference / 'surrealra1n.sh').read_text()
    for function in ('ipados16_mini4_build_sshrd', 'ipados16_mini4_restore_special', 'make_boot_files_ipados16_mini4'):
        if function + '(){' not in text:
            raise ValueError('pinned upstream no longer has expected mini4 functions')
    write_json(reference / 'provenance.json', {'revision': UPSTREAM_REV, 'url': UPSTREAM_URL,
        'script': digest(reference / 'surrealra1n.sh'), 'route': 'SSHRD -> APFS root -> Preboot kernel -> iBEC -l'})
    check_tools()
    return {'reference': UPSTREAM_URL, 'setup_complete': True}


def check_tools():
    rows = json.loads((ROOT / 'sources/downloads.json').read_text())
    needed = {'tools/img4', 'tools/img4tool', 'tools/KPlooshFinder', 'tools/hfsplus', 'tools/gaster', 'sources/ssh.tar.gz'}
    for row in rows:
        if row['path'] in needed and digest(ROOT / row['path'])['sha256'] != row['sha256']:
            raise ValueError('dependency checksum mismatch: ' + row['path'])
    row = json.loads((ROOT / 'sources/iboot-localboot-tool.json').read_text())
    if digest(ROOT / row['local_path'])['sha256'] != row['sha256']:
        raise ValueError('localboot patcher checksum mismatch')
    return ROOT / row['local_path']


def records(folder, names):
    return {name: dict(digest(folder / name), path=str((folder / name).resolve())) for name in names}


def verify_records(rows):
    for name, row in rows.items():
        if digest(Path(row['path'])) != {k: row[k] for k in ('size', 'sha256')}:
            raise ValueError('asset changed: ' + name)


def build_ramdisk(output):
    # HFS+ tools perform many small random writes; assemble on the host filesystem.
    with tempfile.TemporaryDirectory(prefix='n71-sshrd-') as temp:
        work = Path(temp)
        run(ROOT / 'tools/img4', '-i', output / 'ramdisk.native.im4p', '-o', work / 'ramdisk.dmg')
        with (work / 'ramdisk.dmg').open('rb') as source:
            source.seek(1024)
            if source.read(2) not in (b'H+', b'HX'):
                raise ValueError('native ramdisk is not HFS+')
        overlay = make_overlay()
        run(ROOT / 'tools/hfsplus', work / 'ramdisk.dmg', 'grow', '240000000')
        run(ROOT / 'tools/hfsplus', work / 'ramdisk.dmg', 'untar', overlay)
        run(ROOT / 'tools/hfsplus', work / 'ramdisk.dmg', 'extract', 'usr/bin/mount_filesystems', work / 'mount-helper.check')
        if b'exit 1' not in (work / 'mount-helper.check').read_bytes():
            raise ValueError('unexpected automatic disk mounts in SSHRD')
        run(ROOT / 'tools/img4', '-i', work / 'ramdisk.dmg', '-o', work / 'ramdisk.img4', '-A', '-T', 'rdsk', '-M', output / 'diagnostic.im4m')
        shutil.copyfile(work / 'ramdisk.img4', output / 'ramdisk.img4')


def native_assets(native=NATIVE, output=ASSETS):
    patcher = check_tools()
    verify_base(native)
    output = Path(output)
    if output.exists():
        raise ValueError('asset directory exists; choose a new --assets directory')
    output.mkdir(parents=True)
    with zipfile.ZipFile(native) as archive:
        _, identity = base_manifest(archive.read('BuildManifest.plist'))
        names = {'iBSS': 'iBSS', 'iBEC': 'iBEC', 'kernel': 'KernelCache', 'devicetree': 'DeviceTree',
                 'ramdisk': 'RestoreRamDisk', 'trustcache': 'RestoreTrustCache'}
        for name, key in names.items():
            member = relative(identity['Manifest'][key]['Info']['Path'])
            with archive.open(member) as src, (output / (name + '.native.im4p')).open('xb') as dest:
                shutil.copyfileobj(src, dest)
    for name in ('iBSS', 'iBEC'):
        key = BASE['keys'][name]
        run(ROOT / 'tools/img4', '-i', output / (name + '.native.im4p'), '-o', output / (name + '.raw'), '-k', key)
        if b'iBoot-' not in (output / (name + '.raw')).read_bytes():
            raise ValueError('invalid decrypted native loader')
        opts = ['-b', DIAG_ARGS] if name == 'iBEC' else []
        run(patcher, output / (name + '.raw'), output / (name + '.diag.raw'), *opts)
    run(ROOT / 'tools/img4', '-i', output / 'kernel.native.im4p', '-o', output / 'kernel.raw')
    if BASE['kernel_build'].encode() not in (output / 'kernel.raw').read_bytes():
        raise ValueError('unexpected 15.8.8 kernel build string')
    run(ROOT / 'tools/KPlooshFinder', output / 'kernel.raw', output / 'kernel.patched.raw')
    from kernel_delta import write_kernel_delta
    write_kernel_delta(output / 'kernel.raw', output / 'kernel.patched.raw', output / 'kernel.diff')
    ticket_file = ROOT / 'sources/diagnostic-tickets/0x8000.shsh'
    expected = next(r for r in json.loads((ticket_file.parent / 'provenance.json').read_text()) if r['path'].endswith('0x8000.shsh'))
    if digest(ticket_file)['sha256'] != expected['sha256']:
        raise ValueError('diagnostic ticket checksum mismatch')
    ticket = plistlib.loads(ticket_file.read_bytes())['ApImg4Ticket']
    (output / 'diagnostic.im4m').write_bytes(ticket)
    for name, tag in (('iBSS', 'ibss'), ('iBEC', 'ibec')):
        run(ROOT / 'tools/img4', '-i', output / (name + '.diag.raw'), '-o', output / (name + '.img4'), '-A', '-T', tag, '-M', output / 'diagnostic.im4m')
    run(ROOT / 'tools/img4', '-i', output / 'kernel.native.im4p', '-o', output / 'kernel.img4', '-T', 'rkrn', '-P', output / 'kernel.diff', '-M', output / 'diagnostic.im4m')
    run(ROOT / 'tools/img4', '-i', output / 'kernel.img4', '-o', output / 'kernel.readback.raw')
    if (output / 'kernel.readback.raw').read_bytes() != (output / 'kernel.patched.raw').read_bytes():
        raise ValueError('native diagnostic kernel roundtrip failed')
    for name, tag in (('devicetree', 'rdtr'), ('trustcache', 'rtsc')):
        run(ROOT / 'tools/img4', '-i', output / (name + '.native.im4p'), '-o', output / (name + '.img4'), '-T', tag, '-M', output / 'diagnostic.im4m')
    build_ramdisk(output)
    report = {'target_board': 'n71ap', 'system': '15', 'variant': 'mini4-route-native15', 'base_system': {'version': BASE_VERSION, 'build': BASE_BUILD, 'board': BASE['board']}, 'bootargs': DIAG_ARGS,
        'files': records(output, [n + '.img4' for n in ('iBSS', 'iBEC', 'kernel', 'devicetree', 'trustcache', 'ramdisk')]),
        'sources': records(output, ['iBSS.raw', 'iBEC.raw']), 'device_modified': False, 'native_ipsw': str(Path(native).resolve())}
    write_json(output / 'assets.json', report)
    return report


def local_loaders(assets, output, root_device, ticket):
    import re
    if not re.fullmatch(r'disk(?:1s|0s1s)[1-9][0-9]*', root_device):
        raise ValueError('invalid dynamically discovered root device')
    patcher = check_tools()
    report = json.loads((assets / 'assets.json').read_text())
    verify_base_profile(report)
    verify_records(report['sources'])
    # The native15 SSHRD may expose disk0s1sN; iOS16 uses disk1sN.
    install_device = root_device
    root_device = 'disk1s' + re.fullmatch(r'disk(?:1s|0s1s)([1-9][0-9]*)', root_device).group(1)
    args = nand_bootargs(root_device)
    validate_nand_policy(args)
    output.mkdir(parents=True, exist_ok=True)
    for name, tag in (('iBSS', 'ibss'), ('iBEC', 'ibec')):
        patched = output / (name + '.raw')
        options = ['-b', args, '-l'] if name == 'iBEC' else []
        log = run(patcher, Path(report['sources'][name + '.raw']['path']), patched, *options)
        (output / (name + '.log')).write_text(log)
        if name == 'iBEC':
            if 'getting local_boot_patch() patch' not in log or args.encode() not in patched.read_bytes():
                raise ValueError('localboot patch or boot arguments missing')
            control = output / 'iBEC.without-local.raw'
            run(patcher, Path(report['sources']['iBEC.raw']['path']), control, '-b', args)
            before, after = control.read_bytes(), patched.read_bytes()
            changed = [i for i, (a, b) in enumerate(zip(before, after)) if a != b]
            if len(before) != len(after) or not changed:
                raise ValueError('localboot control differs unexpectedly')
            offset = changed[0] & ~3
            if (after[offset:offset + 8] != bytes.fromhex('00008052c0035fd6')
                    or before[:offset] != after[:offset] or before[offset + 8:] != after[offset + 8:]):
                raise ValueError('localboot change escaped expected return-zero stub')
        run(ROOT / 'tools/img4', '-i', patched, '-o', output / (name + '.img4'), '-A', '-T', tag, '-M', ticket)
    return {'base_system': {'version': BASE_VERSION, 'build': BASE_BUILD, 'board': BASE['board']}, 'root_device': root_device, 'install_device': install_device, 'bootargs': args, 'files': records(output, ['iBSS.img4', 'iBEC.img4']), 'localboot': True}


def explicit_boot_bundle(assets, state, output, *, serial=False):
    """Prepare all RAM-loaded NAND boot components from this installed session."""
    import re
    from n71_restore_package import im4p, der, TARGET
    if state.get('phase') != 'installed' or state.get('target') != TARGET or state.get('identity', {}).get('ecid') != state.get('ecid'):
        raise ValueError('A complete installation session for this device is required.')
    verify_records(state['replacements'])
    verify_records({'ticket': state['ticket']})
    report = json.loads((assets / 'assets.json').read_text())
    verify_base_profile(report)
    verify_records(report['sources'])
    match = re.fullmatch(r'disk(?:1s|0s1s)([1-9][0-9]*)', state['root_device'])
    if not match:
        raise ValueError('invalid installed system volume')
    root = 'disk1s' + match.group(1)
    args = nand_bootargs(root, serial=serial)
    validate_nand_policy(args)
    patcher = check_tools()
    ticket = Path(state['ticket']['path'])
    output.mkdir(parents=True, exist_ok=False)
    for name, tag in (('iBSS', 'ibss'), ('iBEC', 'ibec')):
        raw = Path(report['sources'][name + '.raw']['path'])
        patched = output / (name + '.raw')
        log = run(patcher, raw, patched, *(['-b', args] if name == 'iBEC' else []))
        (output / (name + '.log')).write_text(log)
        if name == 'iBEC' and ('getting local_boot_patch() patch' in log or args.encode() not in patched.read_bytes()):
            raise ValueError('Full-component boot requires an iBEC patched without -l.')
        run(ROOT / 'tools/img4', '-i', patched, '-o', output / (name + '.img4'), '-A', '-T', tag, '-M', ticket)
        readback = output / (name + '.readback.raw')
        run(ROOT / 'tools/img4', '-i', output / (name + '.img4'), '-o', readback)
        if readback.read_bytes() != patched.read_bytes():
            raise ValueError('bootloader packaging readback mismatch')
    # Use the matching official native SEP capsule, preserving its encrypted
    # payload/KBAG; do not substitute another device's historical IMG4 ticket.
    verify_base(Path(report.get('native_ipsw', NATIVE)))
    with zipfile.ZipFile(Path(report.get('native_ipsw', NATIVE))) as archive:
        _, identity = base_manifest(archive.read('BuildManifest.plist'))
        native_sep = archive.read(relative(identity['Manifest']['SEP']['Info']['Path']))
    source_bytes = {role: Path(state['replacements'][role + '.img4']['path']).read_bytes()
                    for role in ('devicetree', 'trustcache', 'kernel')}
    source_bytes['sep'] = native_sep
    tags = {'devicetree': (b'rdtr', (b'dtre', b'rdtr')),
            'sep': (b'rsep', (b'sepi', b'rsep')),
            'trustcache': (b'rtsc', (b'trst', b'rtsc')),
            'kernel': (b'rkrn', (b'krnl', b'rkrn'))}
    source_records = {}
    for role, data in source_bytes.items():
        _, fields = im4p(data)
        kind, allowed = tags[role]
        if fields[1][1] not in allowed:
            raise ValueError('wrong installed component type: ' + role)
        retagged = der(0x30, b''.join(der(0x16, kind) if i == 1 else field[2]
                                    for i, field in enumerate(fields)))
        unsigned = output / (role + '.im4p')
        unsigned.write_bytes(retagged)
        destination = output / (role + '.img4')
        run(ROOT / 'tools/img4', '-i', unsigned, '-o', destination, '-M', ticket)
        check = output / (role + '.readback.im4p')
        run(ROOT / 'tools/img4tool', '-e', '-p', check, destination)
        if check.read_bytes() != retagged:
            raise ValueError('RAM component envelope readback mismatch: ' + role)
        _, final = im4p(destination.read_bytes(), kind)
        if fields[3][1] != final[3][1] or [f[2] for f in fields[4:]] != [f[2] for f in final[4:]]:
            raise ValueError('RAM component payload or trailing metadata changed: ' + role)
        source_records[role] = {'source_sha256': hashlib.sha256(data).hexdigest(),
                                'payload_sha256': hashlib.sha256(fields[3][1]).hexdigest(),
                                'tag': kind.decode(), 'payload_preserved': True}
    result = {'mode': 'explicit-nand', 'ecid': state['ecid'],
        'base_system': report['base_system'], 'root_device': root,
        'install_device': state['root_device'], 'bootargs': args,
        'ramdisk': False, 'localboot': False, 'runtime_verified': False, 'serial': serial, 'serial_mode': 3 if serial else 0,
        'files': records(output, [n + '.img4' for n in ('iBSS', 'iBEC', 'devicetree', 'sep', 'trustcache', 'kernel')]),
        'sources': source_records}
    write_json(output / 'bundle.json', result)
    return result
