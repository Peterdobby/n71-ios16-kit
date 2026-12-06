#!/usr/bin/env python3
"""Assemble the EXISTING N71 Stage18U port as an experimental tethered IPSW.

check/export run without administrator access. build uses sudo only to populate
an APFS image, never to access a phone. Existing N71 patches are not rerun.
"""
import argparse
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import subprocess
import tarfile
import zipfile

from n71_restore_package import (TARGET, checked_file, component_paths, digest,
    export_components, im4p, load_candidate, native_manifest, pack_ipsw, relative, system_layers)

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE_SHA256 = '88b9bed78bf9adf559dcc790d5c8b9dab92cbec0e7c20ebae5c56e01ceb809d4'
DEFAULT_CANDIDATE = ROOT / 'work/candidate'


def progress(work, phase, **details):
    state = {'phase': phase, **details}
    path = Path(work) / 'progress.json'
    temporary = path.with_suffix('.new')
    temporary.write_text(json.dumps(state, ensure_ascii=False, indent=2) + '\n')
    temporary.replace(path)
    print(phase, flush=True)


def run(*arguments, output=None):
    result = subprocess.run([str(a) for a in arguments], stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    if result.returncode:
        # Do not echo argv: img4 may have received a firmware IV/key.
        raise RuntimeError(Path(str(arguments[0])).name + ' failed: ' +
                           result.stderr.decode(errors='replace')[-4000:])
    if output is not None:
        Path(output).write_bytes(result.stdout)
    return result.stdout


def tool(directory, name):
    path = Path(directory) / name
    if not path.is_file() or not os.access(path, os.X_OK):
        raise FileNotFoundError('missing executable tool: ' + str(path))
    return path


def validate_layers(layers):
    types, total, files = {}, 0, 0
    for path in layers:
        with tarfile.open(path, 'r|gz') as archive:
            layer_names = set()
            for item in archive:
                name = relative(item.name)
                if name in layer_names:
                    raise ValueError('duplicate archive entry: ' + name)
                layer_names.add(name)
                if not (item.isfile() or item.isdir() or item.issym() or item.islnk()):
                    raise ValueError('unsupported archive file type: ' + name)
                if item.islnk():
                    target = relative(item.linkname)
                    if types.get(target) != 'file':
                        raise ValueError('hardlink target must be a prior regular file: ' + name)
                for parent in Path(name).parents:
                    if types.get(parent.as_posix()) in ('symlink', 'file'):
                        raise ValueError('archive traverses a non-directory: ' + name)
                kind = 'directory' if item.isdir() else 'symlink' if item.issym() else 'file'
                if name in types and (types[name] == 'directory') != (kind == 'directory'):
                    raise ValueError('overlay changes directory type: ' + name)
                types[name] = kind
                total += item.size if item.isfile() else 0
                files += 1
    for name in types:
        if any(types.get(p.as_posix()) == 'symlink' for p in Path(name).parents):
            raise ValueError('archive path has a symlink ancestor: ' + name)
    return {'entries': files, 'uncompressed_bytes': total}


def root_image(candidate, layers, template, output, work):
    # Mirror the upstream APFS template/ULFO/asr flow, populating it with the
    # already patched N71 archive instead of applying any SE hardware patches.
    if digest(template)['sha256'] != TEMPLATE_SHA256:
        raise ValueError('APFS template differs from the inspected SE template')
    progress(work, 'validating_system_archives')
    info = validate_layers(layers)
    image = work / 'rootfs-rw.dmg'
    mount = work / 'rootfs-mount'
    mount.mkdir()
    shutil.copyfile(template, image)
    size_mib = max(12000, (info['uncompressed_bytes'] * 12 // 10) // (1024 * 1024) + 1024)
    # Conversion temporarily needs both the writable and ULFO image.
    if shutil.disk_usage(work).free < (size_mib * 2 + 1024) * 1024 * 1024:
        raise OSError('insufficient free space for writable image plus ULFO conversion')
    run('/usr/bin/hdiutil', 'resize', '-size', str(size_mib) + 'm', image)
    progress(work, 'awaiting_administrator', purpose='Populate this build’s APFS image with original ownership; no phone operations.')
    attached = False
    try:
        run('/usr/bin/sudo', '/usr/bin/hdiutil', 'attach', '-nobrowse', '-owners', 'on',
            '-mountpoint', mount, image)
        attached = True
        run('/usr/bin/sudo', '/usr/sbin/diskutil', 'enableOwnership', mount)
        run('/usr/bin/sudo', '/sbin/mount', '-urw', mount)
        for layer in layers:
            progress(work, 'populating_system_image', layer=layer.name)
            run('/usr/bin/sudo', '/usr/bin/tar', '-xpf', layer, '-C', mount)
        progress(work, 'verifying_system_image')
        version = plistlib.loads((mount / 'System/Library/CoreServices/SystemVersion.plist').read_bytes())
        if (version.get('ProductVersion'), version.get('ProductBuildVersion')) != ('16.2', '20C65'):
            raise ValueError('materialized root system version differs')
        backboard = mount / 'usr/libexec/backboardd'
        if digest(backboard)['sha256'] != '508a8693fd55271e09dd011da8cc36902e5636e156e9e89208da9255388bf9ae':
            raise ValueError('existing N71 BackBoard patch was lost')
        from n71_launchd_fix import verify_detached
        launchd=mount/'System/Library/xpc/launchd.plist'
        launchd_sig=launchd.with_suffix('.plist.sig')
        launchd_proof=verify_detached(launchd.read_bytes(),launchd_sig.read_bytes())
        expected=json.loads((candidate/'launchd-signature-fix.json').read_text())['after_signature']
        if {row['cdhash'] for row in launchd_proof}!={row['cdhash'] for row in expected}:
            raise ValueError('materialized launchd cache does not match the verified repair')
        from verify_dyld_20c65 import verify_cache_set
        cache = verify_cache_set(mount / 'System/Library/Caches/com.apple.dyld')
        if cache['invalid_pages'] or cache['files_checked'] != 42:
            raise ValueError('materialized dyld cache set failed validation')
        for name in ('usr/libexec/backboardd', 'sbin/launchd', 'Applications/Setup.app/Setup'):
            if (mount / name).stat().st_uid != 0:
                raise ValueError('system ownership was not preserved: ' + name)
        cache['launchd_signature']=launchd_proof
        (work / 'rootfs-validation.json').write_text(json.dumps(cache, indent=2) + '\n')
    finally:
        if attached:
            # Never recursively clean a work directory if detach fails.
            run('/usr/bin/sudo', '/usr/bin/hdiutil', 'detach', mount)
    progress(work, 'converting_rootfs_to_ULFO')
    run('/usr/bin/hdiutil', 'convert', '-format', 'ULFO', '-o', output, image)
    run('/usr/sbin/asr', 'imagescan', '--source', output)
    image.unlink()
    return dict(info, template=digest(template), image=digest(output), system_partition_mib=size_mib, dyld_pages_valid=True)


def build_ramdisk(ipad, tools, work):
    with zipfile.ZipFile(ipad) as archive:
        manifest = plistlib.loads(archive.read('BuildManifest.plist'))
        if (manifest.get('ProductVersion'), manifest.get('ProductBuildVersion')) != ('16.2', '20C65') or 'iPad6,12' not in manifest.get('SupportedProductTypes', []):
            raise ValueError('restore ramdisk donor must be iPad5 16.2 / 20C65')
        identities = [i for i in manifest['BuildIdentities'] if i['Info']['DeviceClass'] == 'j72sap'
                      and i['Info'].get('RestoreBehavior') == 'Erase']
        if len(identities) != 1:
            raise ValueError('missing unique j72sap restore identity')
        for key, name in [('RestoreRamDisk', 'ipad-ramdisk.im4p'), ('RestoreTrustCache', 'ipad-ramdisk-trust.im4p')]:
            member = relative(identities[0]['Manifest'][key]['Info']['Path'])
            with archive.open(member) as source, (work / name).open('xb') as dest:
                shutil.copyfileobj(source, dest)
    img4, apfs, ldid = [tool(tools, n) for n in ('img4', 'apfs-tool', 'ldid')]
    raw, trust = work / 'ramdisk.raw', work / 'ramdisk-trust.raw'
    run(img4, '-i', work / 'ipad-ramdisk.im4p', '-o', raw)
    run(img4, '-i', work / 'ipad-ramdisk-trust.im4p', '-o', trust)
    changed = []
    for member, patcher, preserve_entitlements in (
        ('usr/lib/libTelephonyUtilDynamic.dylib', 'bbupdaterpatch', False),
        ('usr/local/bin/restored_external', 'restored_external64_patcher', True)):
        before, after = work / Path(member).name, work / (Path(member).name + '.patched')
        run(apfs, raw, 'extract', member, before)
        run(tool(tools, patcher), before, after)
        if before.read_bytes() == after.read_bytes():
            raise ValueError('restore patcher made no change: ' + patcher)
        if preserve_entitlements:
            ents = work / 'restored-entitlements.plist'
            run(ldid, '-e', before, output=ents)
            run(ldid, '-S' + str(ents), after)
        else:
            run(ldid, '-S', after)
        run(apfs, raw, 'rm', member)
        run(apfs, raw, 'add', after, member)
        run(apfs, raw, 'chmod', '755', member)
        readback = work / (Path(member).name + '.readback')
        run(apfs, raw, 'extract', member, readback)
        if digest(readback) != digest(after):
            raise ValueError('ramdisk patch readback mismatch')
        changed.append(after)
    # SE's packaging recipe changes these two binaries. Register their new hashes
    # in the restore trustcache too, rather than leaving the old ramdisk cache.
    run(tool(tools, 'trustcache'), 'append', '-f', '1', trust, *changed)
    ramdisk, trustcache = work / 'ramdisk.im4p', work / 'restore-trustcache.im4p'
    run(img4, '-i', raw, '-o', ramdisk, '-A', '-T', 'rdsk')
    run(img4, '-i', trust, '-o', trustcache, '-A', '-T', 'rtsc')
    return ramdisk, trustcache


def build_iboot(native, tools, work, *, prepared=None, raw=None, key_file=None):
    if prepared:
        data = prepared.read_bytes()
        payload, _ = im4p(data, b'ibot')
        if payload != data:
            raise ValueError('--iboot must be an unpersonalized IM4P')
        return prepared
    img4 = tool(tools, 'img4')
    if raw is None:
        with zipfile.ZipFile(native) as archive:
            _, identity = native_manifest(archive.read('BuildManifest.plist'))
            member = component_paths(identity)['iboot']
            encrypted = work / 'iboot-native.im4p'
            encrypted.write_bytes(archive.read(member))
        raw = work / 'iboot.raw'
        args = []
        if key_file:
            key = key_file.read_text().strip()
            if not re.fullmatch(r'[0-9a-fA-F]{96}', key):
                raise ValueError('iBoot key file must contain a 96-character IV+key')
            args = ['-k', key]
        run(img4, '-i', encrypted, '-o', raw, *args)
    if b'iBoot-' not in raw.read_bytes():
        raise ValueError('native iBoot is not decrypted; supply --iboot-key-file or --iboot-raw')
    patched = work / 'iboot-ssv.raw'
    run(tool(tools, 'iBootpatch2'), '-R', '-i', raw, '-o', patched)
    if patched.read_bytes() == raw.read_bytes() or patched.stat().st_size != raw.stat().st_size:
        raise ValueError('unexpected SSV iBoot patch output')
    output = work / 'iboot.im4p'
    run(img4, '-i', patched, '-o', output, '-A', '-T', 'ibot')
    readback = work / 'iboot-roundtrip.raw'
    run(img4, '-i', output, '-o', readback)
    if readback.read_bytes() != patched.read_bytes():
        raise ValueError('iBoot packaging roundtrip failed')
    return output


def build(args):
    from n71_launchd_fix import validate_package
    validate_package(args.candidate)
    receipt, dependencies, inputs = load_candidate(args.candidate)
    # Validate cheap inputs before asking sudo or allocating an image.
    with zipfile.ZipFile(args.native) as native:
        native_manifest(native.read('BuildManifest.plist'))
    args.output.mkdir(parents=True, exist_ok=False)
    work = args.output / 'work'
    work.mkdir()
    export_components(args.candidate, args.output / 'components')
    artifacts = {role: args.output / 'components' / (role + '.im4p')
                 for role in ('kernel', 'devicetree', 'trustcache', 'sep')}
    if args.ramdisk:
        artifacts['ramdisk'], artifacts['restore_trustcache'] = args.ramdisk, args.restore_trustcache
    else:
        artifacts['ramdisk'], artifacts['restore_trustcache'] = build_ramdisk(args.ipad, args.tools, work)
    artifacts['iboot'] = build_iboot(args.native, args.tools, work, prepared=args.iboot,
                                    raw=args.iboot_raw, key_file=args.iboot_key_file)
    artifacts['rootfs'] = args.output / 'rootfs.dmg'
    image = root_image(args.candidate, system_layers(args.candidate, inputs),
                       args.template, artifacts['rootfs'], work)
    output = args.output / 'iPhone8,1_n71ap_16.2_20C65_Stage18U_Custom_Restore.ipsw'
    progress(work, 'packing_and_verifying_IPSW')
    report = pack_ipsw(args.native, artifacts, output, system_partition_mib=image['system_partition_mib'])
    report['rootfs_build'] = image
    report['reused_port'] = {'profile': '18u', 'source': str(args.candidate),
                           'hardware_patches_reapplied': False, 'kernel_payload_rebuilt': False}
    (args.output / 'build.json').write_text(json.dumps(report, indent=2) + '\n')
    progress(work, 'complete', ipsw=str(output), sha256=report['output']['sha256'])
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('check', 'export-components', 'build'))
    parser.add_argument('--candidate', type=Path, default=DEFAULT_CANDIDATE)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--native', type=Path, help='original iPhone8,1 15.8.8 / 19H422 IPSW')
    parser.add_argument('--ipad', type=Path, help='iPad5 16.2 / 20C65 IPSW, for restore ramdisk only')
    parser.add_argument('--template', type=Path, default=ROOT / 'components/restore-template.dmg', help='same APFS template used by the SE builder')
    parser.add_argument('--tools', type=Path, default=ROOT / 'tools')
    iboot = parser.add_mutually_exclusive_group()
    iboot.add_argument('--iboot', type=Path, help='already SSV-patched N71 19H422 ibot IM4P')
    iboot.add_argument('--iboot-raw', type=Path, help='decrypted N71 19H422 iBoot raw input')
    iboot.add_argument('--iboot-key-file', type=Path, help='N71 19H422 iBoot IV+key, not iBSS/iBEC keys')
    parser.add_argument('--ramdisk', type=Path, help='already patched 20C65 rdsk IM4P')
    parser.add_argument('--restore-trustcache', type=Path, help='matching patched ramdisk rtsc IM4P')
    args = parser.parse_args()
    try:
        if args.action == 'check':
            from n71_launchd_fix import validate_package
            validate_package(args.candidate)
            receipt, dependencies, inputs = load_candidate(args.candidate)
            layers = validate_layers(system_layers(args.candidate, inputs))
            result = {'target': TARGET, 'verified_inputs': sorted(inputs), 'layers': layers,
                      'hardware_patches_reused': True, 'firmware_built': False}
        elif args.action == 'export-components':
            if not args.output:
                parser.error('--output is required')
            result = export_components(args.candidate, args.output)
        else:
            if not all((args.output, args.native, args.template)):
                parser.error('build requires --output, --native, --template')
            if bool(args.ramdisk) != bool(args.restore_trustcache):
                parser.error('--ramdisk and --restore-trustcache must be supplied together')
            if not args.ramdisk and not args.ipad:
                parser.error('build requires --ipad or an already patched ramdisk/trustcache pair')
            result = build(args)
        print(json.dumps(result, ensure_ascii=False, indent=2))
    except (OSError, ValueError, KeyError, RuntimeError, tarfile.TarError, zipfile.BadZipFile) as error:
        parser.exit(2, f'build failed: {error}\n')


if __name__ == '__main__':
    main()
