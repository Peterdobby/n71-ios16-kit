#!/usr/bin/env python3
"""N71 Kit: build, install and tether boot iOS 16.2 from iOS 15.8.8."""
import argparse
import codecs
import os
import selectors
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import time

from firmware_audit import ROOT, run, write_json
from device_identity import identity
from nand_link import Native15Link, operation_lock
from n71_dcsd import select_serial_port, capture_serial
from n71_boot_policy import validate_nand_policy
from nand_layout import volume_list, volume_metadata, shell
from n71_restore_package import TARGET, digest, load_candidate, normalize, export_components, checked_file, system_layers
from build_n71_ipsw import validate_layers
from n71_assets import (ASSETS, CANDIDATE, NATIVE, UPSTREAM_URL, setup,
    check_tools, native_assets, local_loaders, verify_records, verify_base_profile, fetch_base, BASE, BASE_VERSION, BASE_BUILD, explicit_boot_bundle)

LABEL = 'Surreal16Mini4'


def save(folder, state):
    write_json(folder / 'session.json', state)


def session(ecid, name):
    if ecid <= 0 or not re.fullmatch(r'[a-zA-Z0-9_-]+', name):
        raise ValueError('invalid ECID or session name')
    folder = ROOT / 'device/sessions' / f'{ecid:x}' / name
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / 'session.json'
    state = json.loads(path.read_text()) if path.exists() else {'ecid': ecid, 'target': TARGET,
        'route': 'n71-kit', 'upstream': UPSTREAM_URL, 'runtime_verified': False}
    if state['ecid'] != ecid or state['target'] != TARGET:
        raise ValueError('session identity mismatch')
    return folder, state


def component_export_directory(assets, report):
    expected=report['port_components']['components']
    declared=report.get('port_components_directory')
    directories=[Path(declared) if Path(declared).is_absolute() else assets/declared] if declared else sorted(assets.glob('port-components*'))
    for directory in directories:
        if not directory.is_dir() or directory.is_symlink():
            continue
        metadata=directory/'components.json'
        if not metadata.exists():
            continue
        actual=json.loads(metadata.read_text())
        if actual.get('components')!=expected:
            continue
        for row in expected.values():
            checked_file(directory,row['file'],row)
        return directory
    raise ValueError('The component export does not match its receipt; rebuild in a new --assets directory.')


def connected(ecid):
    recovery = shutil.which('irecovery')
    if not recovery:
        raise ValueError('irecovery missing')
    before = identity(recovery, ecid)
    if before['board'] != 'n71ap' or before['chip'] != 0x8000 or before['bdid'] != 4 or before['mode'].upper() != 'DFU':
        raise ValueError('The selected N71AP ECID must be in DFU.')
    return recovery, before


def run_live_command(command, log_path, timeout):
    """Tee native tool progress, including carriage-return bars, without buffering."""
    with log_path.open('wb') as log:
        process = subprocess.Popen(list(map(str, command)), stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT, bufsize=0)
        decoder = codecs.getincrementaldecoder('utf-8')(errors='replace')
        deadline = time.monotonic() + timeout
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise subprocess.TimeoutExpired(command, timeout)
                    if not selector.select(min(remaining, 0.25)):
                        continue
                    data = os.read(process.stdout.fileno(), 65536)
                    if not data:
                        break
                    log.write(data)
                    log.flush()
                    sys.stdout.write(decoder.decode(data))
                    sys.stdout.flush()
                sys.stdout.write(decoder.decode(b'', final=True))
                sys.stdout.flush()
            return process.wait(timeout=max(0.01, deadline - time.monotonic()))
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
            process.stdout.close()


def usb_boot(ecid, bundle, folder, local=False, nand=False):
    if nand:
        validate_nand_policy(bundle.get('bootargs',''))
    check_tools()
    recovery, before = connected(ecid)
    verify_base_profile(bundle)
    verify_records(bundle['files'])
    if nand and (bundle.get('mode') != 'explicit-nand' or bundle.get('localboot') is not False or bundle.get('ramdisk') is not False or bundle.get('ecid') != ecid):
        raise ValueError('Full NAND boot bundle identity or mode mismatch.')
    events = []
    def step(label, command, timeout=90, title=None):
        log = folder / (str(len(events)).zfill(2) + '-' + label + '.log')
        title = title or {'checkm8': 'Preparing DFU boot', 'reset': 'Resetting DFU transport',
            'devicetree': 'Loading device tree', 'ramdisk': 'Loading SSH RAM disk',
            'firmware': 'Loading trust cache', 'rsepfirmware': 'Loading native SEP', 'bootx': 'Starting the iOS 16 kernel' if nand else 'Starting the SSH environment'}.get(label, label)
        print(title, flush=True)
        event = {'step': label, 'status': 'running', 'log': str(log)}
        events.append(event)
        def record():
            write_json(folder / 'transfers.json', {'events': events, 'runtime_verified': False})
        record()
        try:
            code = run_live_command(command, log, timeout)
            print(flush=True)
            event.update(returncode=code, status='complete' if code == 0 else 'failed')
            if code:
                raise RuntimeError(f'{title} failed (exit {code}); log: {log}')
            print('  done', flush=True)
        except BaseException as error:
            event.update(status='failed_or_interrupted', error=str(error))
            raise
        finally:
            record()

    total = 2 if local else 6
    def send(name, index):
        row = bundle['files'][name]
        size = row.get('size')
        size_text = f"（{size / 1048576:.2f} MiB）" if size is not None else ''
        step('send-' + name, [recovery, '-i', hex(ecid), '-f', row['path']],
             title=f'[{index}/{total}] Sending {name}{size_text}')
    if not before['pwned']:
        step('checkm8', [ROOT / 'tools/gaster', 'pwn'])
    step('reset', [ROOT / 'tools/gaster', 'reset'])
    time.sleep(2)
    _, ready = connected(ecid)
    if not ready['pwned']:
        raise ValueError('pwned DFU not confirmed')
    usb = [recovery, '-i', hex(ecid)]
    for index, name in enumerate(('iBSS.img4', 'iBEC.img4'), 1):
        send(name, index)
        time.sleep(3)
    if local:
        # -l runs the locally installed Preboot chain after iBEC upload.
        return
    if nand:
        ready = identity(recovery, ecid)
        if ready['board'] != 'n71ap' or not ready['mode'].upper().startswith('RECOVERY'):
            raise ValueError('iBEC did not enter component receive mode; further transfers stopped.')
        sequence = (('devicetree', 'devicetree'), ('sep', 'rsepfirmware'), ('trustcache', 'firmware'), ('kernel', 'bootx'))
    else:
        sequence = (('devicetree', 'devicetree'), ('ramdisk', 'ramdisk'), ('trustcache', 'firmware'), ('kernel', 'bootx'))
    for index, (name, command) in enumerate(sequence, 3):
        send(name + '.img4', index)
        step(command, usb + ['-c', command], 30)


def read_serial_panic(path):
    if not path or not Path(path).exists():
        return None
    with Path(path).open('rb') as source:
        source.seek(0, 2)
        source.seek(max(0, source.tell() - 131072))
        text = source.read().decode(errors='replace').replace('\r', '')
    matches = re.findall(r'^panic\(cpu[^\n]+', text, re.MULTILINE)
    if not matches:
        return None
    return {'summary': matches[-1], 'log': str(path)}


def observe_system_boot(ecid, folder, seconds=60, *, serial_log=None):
    """Read-only confirmation of target OS services, never USB transfer success."""
    result = {'confirmed': False, 'expected_ecid': ecid, 'expected_version': '16.2',
              'expected_build': '20C65', 'reason': 'Waiting for target OS USB services'}
    panic = read_serial_panic(serial_log)
    if panic:
        result.update(panic=panic, reason='DCSD captured a kernel panic: ' + panic['summary'])
        write_json(folder / 'runtime-observation.json', result)
        print(result['reason'], flush=True)
        return result
    deadline, notice = time.monotonic() + seconds, 0
    id_tool, info_tool = shutil.which('idevice_id'), shutil.which('ideviceinfo')
    if not id_tool or not info_tool:
        result['reason'] = 'idevice_id/ideviceinfo are missing; automatic boot confirmation is unavailable'
    else:
        print('bootx sent; verifying the running OS. Transfer 100% does not prove a successful boot.', flush=True)
        while time.monotonic() < deadline:
            panic = read_serial_panic(serial_log)
            if panic:
                result.update(panic=panic, reason='DCSD captured a kernel panic: ' + panic['summary'])
                break
            if time.monotonic() >= notice:
                print(result['reason'] + '…', flush=True)
                notice = time.monotonic() + 10
            try:
                ids = subprocess.run([id_tool, '-l'], capture_output=True, text=True, timeout=5)
                devices = [line.strip() for line in ids.stdout.splitlines() if line.strip()] if ids.returncode == 0 else []
                if len(devices) > 1:
                    result['reason'] = 'Multiple USB devices detected; boot identity cannot be verified'
                    break
                if len(devices) == 1:
                    info = subprocess.run([info_tool, '-u', devices[0], '-x'], capture_output=True, timeout=6)
                    if info.returncode == 0:
                        fields = plistlib.loads(info.stdout)
                        raw_ecid = fields.get('UniqueChipID')
                        actual_ecid = int(raw_ecid, 0) if isinstance(raw_ecid, str) else int(raw_ecid)
                        result['observed'] = {key: fields.get(key) for key in ('ProductType', 'ProductVersion', 'BuildVersion', 'UniqueChipID', 'HardwareModel')}
                        if actual_ecid != ecid:
                            result['reason'] = 'The USB service ECID differs from the installed device'
                            break
                        if (fields.get('ProductType'), fields.get('ProductVersion'), fields.get('BuildVersion')) == ('iPhone8,1', '16.2', '20C65'):
                            result.update(confirmed=True, reason='Confirmed the same device running 16.2/20C65 OS services; Hello/home screen still requires visual confirmation')
                            break
                        result['reason'] = 'USB OS services appeared, but the OS version differs from the target'
                    else:
                        result['reason'] = 'USB device appeared, but OS services are not readable yet (booting or locked)'
            except (subprocess.TimeoutExpired, ValueError, TypeError, plistlib.InvalidFileException):
                result['reason'] = 'OS services have not returned a valid identity; live boot unconfirmed'
            time.sleep(min(2, max(0, deadline - time.monotonic())))
    write_json(folder / 'runtime-observation.json', result)
    print(result['reason'] if result['confirmed'] else 'Live boot unconfirmed: ' + result['reason'], flush=True)
    return result


def stream(link, command, path, folder, label):
    with (folder / (label + '.log')).open('wb') as log, path.open('rb') as source:
        process = subprocess.Popen(link.ssh_args(command), stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT, env=link.env)
        try:
            sent, notice = 0, 0
            while True:
                data = source.read(1024 * 1024)
                if not data:
                    break
                process.stdin.write(data)
                sent += len(data)
                if time.monotonic() >= notice:
                    print(f'{label}: {sent / 1e9:.2f}/{path.stat().st_size / 1e9:.2f} GB', flush=True)
                    notice = time.monotonic() + 15
            process.stdin.close()
            if process.wait(timeout=180):
                raise RuntimeError('USB SSH write/extract failed: ' + label)
        finally:
            if not process.stdin.closed:
                process.stdin.close()
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def parse_preboot_active(value):
    # Real 19H422 logs use a 40-digit boot manifest hash; older layouts use UUIDs.
    active = value.strip()
    if not re.fullmatch(r'(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12})', active):
        raise ValueError('Invalid Preboot active identifier; expected a 40-digit hexadecimal hash or a UUID.')
    return active


def choose_preboot_files(paths, base):
    if not base.startswith('/mnt6/') or base != '/mnt6/' + parse_preboot_active(base[len('/mnt6/'):]):
        raise ValueError('invalid Preboot active directory')
    selected = {}
    for role, pattern in (
        ('kernel', r'/System/Library/Caches/com\.apple\.kernelcaches/kernelcache$'),
        ('devicetree', r'/(?:devicetree(?:\.n71ap)?(?:\.img4|\.im4p)?)$'),
        ('trustcache', r'/(?:statictrustcache(?:\.img4|\.im4p)?|trustcache(?:\.img4|\.im4p)?)$')):
        found = [p for p in paths if p.startswith(base + '/') and '..' not in Path(p).parts and re.search(pattern, p, re.I)]
        if len(found) != 1:
            raise ValueError(f'cannot uniquely identify live Preboot {role}: {found}')
        selected[role] = found[0]
    return selected


def discover(link):
    devices = volume_list(link)
    metadata = volume_metadata(link)
    if not devices or not devices.issubset(metadata):
        raise ValueError('APFS volume metadata incomplete')
    if any(v['name'] == LABEL for v in metadata.values()):
        raise ValueError('An experimental system volume already exists; refusing to repeat installation.')
    preboot = [d for d, v in metadata.items() if v['role'] == 16 and not v['encrypted']]
    if len(preboot) != 1:
        raise ValueError('cannot uniquely identify unencrypted Preboot')
    shell(link, 'test -z "$(/sbin/mount | /usr/bin/grep -E \' on /mnt(1|6|8) \')"; /bin/mkdir -p /mnt1 /mnt6 /mnt8')
    native = []
    for dev, row in metadata.items():
        if row['role'] != 1 or row['encrypted']:
            continue
        if shell(link, '/sbin/mount_apfs -o ro ' + shlex.quote(dev) + ' /mnt1', check=False).returncode:
            continue
        try:
            cp = link.call('/bin/cat /mnt1/System/Library/CoreServices/SystemVersion.plist', check=False)
            if cp.returncode == 0:
                version = plistlib.loads(cp.stdout)
                if (version.get('ProductVersion'), version.get('ProductBuildVersion')) == (BASE_VERSION, BASE_BUILD):
                    native.append(dev)
        finally:
            shell(link, '/sbin/umount /mnt1')
    if len(native) != 1:
        raise ValueError('Exactly one native 15.8.8/19H422 system volume matching the boot assets is required.')
    return devices, metadata, native[0], preboot[0]


def install_root(link, folder, state, layers, layer_info, prior):
    state['phase'] = 'creating_root'
    save(folder, state)
    reserve = layer_info['uncompressed_bytes'] + 1024 * 1024 * 1024
    shell(link, f'/sbin/newfs_apfs -A -D -o role=r -r {reserve} -v {LABEL} /dev/disk0s1', timeout=90)
    added = set()
    for _ in range(10):
        added = volume_list(link) - prior
        if added:
            break
        time.sleep(1)
    if len(added) != 1:
        raise ValueError('The new system volume cannot be identified uniquely; no fixed disk1sN will be selected.')
    target = added.pop()
    meta = volume_metadata(link)
    if meta.get(target, {}).get('name') != LABEL or meta[target]['encrypted']:
        raise ValueError('new volume identity mismatch')
    state.update(root_device=target.removeprefix('/dev/'), phase='populating_root')
    save(folder, state)
    shell(link, '/sbin/mount_apfs ' + shlex.quote(target) + ' /mnt8')
    try:
        for i, path in enumerate(layers):
            stream(link, '/usr/bin/tar --numeric-owner -xzpf - -C /mnt8', path, folder, f'root-layer-{i}')
        version = plistlib.loads(link.call('/bin/cat /mnt8/System/Library/CoreServices/SystemVersion.plist').stdout)
        if (version.get('ProductVersion'), version.get('ProductBuildVersion')) != ('16.2', '20C65'):
            raise ValueError('installed system version mismatch')
        patched = link.call('/bin/cat /mnt8/usr/libexec/backboardd').stdout
        if hashlib.sha256(patched).hexdigest() != '508a8693fd55271e09dd011da8cc36902e5636e156e9e89208da9255388bf9ae':
            raise ValueError('N71 BackBoard patch missing after extraction')
        if state.get('runtime_provision_required'):
            from runtime_keys import provision
            provision(link,'/mnt8',folder,state)
        state['phase'] = 'root_verified'
        shell(link, "printf '%s' " + shlex.quote(json.dumps({'ecid': state['ecid'], 'build': '20C65', 'route': 'mini4'})) + ' > /mnt8/.surreal-mini4.json; /bin/sync')
        save(folder, state)
    finally:
        shell(link, '/bin/sync; /sbin/umount /mnt8')


def preboot_install(link, folder, state, paths, components, ticket):
    # All original files are backed up and all personalized replacements built
    # before the first live Preboot file is replaced.
    from n71_assets import records
    replacement = folder / 'preboot-new'
    replacement.mkdir()
    for role, tag in (('kernel', b'krnl'), ('devicetree', b'dtre'), ('trustcache', b'trst')):
        data, _ = normalize(components[role].read_bytes(), tag)
        unsigned = replacement / (role + '.im4p')
        unsigned.write_bytes(data)
        run(ROOT / 'tools/img4', '-i', unsigned, '-o', replacement / (role + '.img4'), '-M', ticket)
        readback = replacement / (role + '.readback.im4p')
        run(ROOT / 'tools/img4tool', '-e', '-p', readback, replacement / (role + '.img4'))
        if readback.read_bytes() != data:
            raise ValueError('personalized Preboot payload roundtrip mismatch')
    state['replacements'] = records(replacement, [r + '.img4' for r in paths])
    state['phase'] = 'preboot_write_started'
    save(folder, state)
    shell(link, '/sbin/mount -urw /mnt6')
    for role, remote in paths.items():
        staging = remote + '.surreal-mini4-new'
        stream(link, '/bin/cat > ' + shlex.quote(staging), replacement / (role + '.img4'), folder, 'preboot-upload-' + role)
        data = link.call('/bin/cat ' + shlex.quote(staging)).stdout
        if hashlib.sha256(data).hexdigest() != state['replacements'][role + '.img4']['sha256']:
            raise ValueError('Preboot staging readback failed')
    for role, remote in paths.items():
        # A remote backup as well as the full host copy; never silently overwrite.
        backup = remote + '.surreal-mini4-original'
        shell(link, 'test ! -e ' + shlex.quote(backup) + '; /bin/cp -p ' + shlex.quote(remote) + ' ' + shlex.quote(backup))
        original = link.call('/bin/cat ' + shlex.quote(backup)).stdout
        if hashlib.sha256(original).hexdigest() != state['backups'][role]['sha256']:
            raise ValueError('Preboot remote backup mismatch')
        shell(link, '/bin/mv -f ' + shlex.quote(remote + '.surreal-mini4-new') + ' ' + shlex.quote(remote))
        data = link.call('/bin/cat ' + shlex.quote(remote)).stdout
        if hashlib.sha256(data).hexdigest() != state['replacements'][role + '.img4']['sha256']:
            raise ValueError('live Preboot readback failed')
        state.setdefault('committed_components', []).append(role)
        save(folder, state)
    shell(link, '/bin/sync')
    state['phase'] = 'installed'
    save(folder, state)


def install(args, folder, state):
    if not args.install_ack:
        raise ValueError('Installation adds a system volume, replaces Preboot files and may migrate Data; --install-ack is required.')
    if state.get('phase') not in (None, 'diagnostic_sent'):
        raise ValueError('This session already contains an installation attempt. Inspect its state and backups before continuing.')
    if state.get('base_system') not in (None, {'version': BASE_VERSION, 'build': BASE_BUILD}):
        raise ValueError('Session base system mismatch; use a new --session-name.')
    state['base_system'] = {'version': BASE_VERSION, 'build': BASE_BUILD}
    contract=json.loads((args.candidate/'install-contract.json').read_text())
    state['runtime_provision_required']=contract.get('runtime_overlay',{}).get('provisioning')=='per-install-ssh-keys'
    print('Validating the N71 system layers and all boot components...', flush=True)
    _, _, components = load_candidate(args.candidate)
    from n71_launchd_fix import validate_package
    package=validate_package(args.candidate)
    if 'radio_candidate' in package['manifest']:
        raise ValueError('Experimental radio candidates cannot be installed through the stable entry point.')
    layers = system_layers(args.candidate, components)
    info = validate_layers(layers)
    report = json.loads((args.assets / 'assets.json').read_text())
    verify_base_profile(report)
    verify_records(report['files'])
    state.pop('last_error', None)
    # Require an explicit DFU boot in this session unless continuing the same
    # recorded native15 SSHRD, with strict live ECID verification either way.
    if not args.resume_sshrd:
        _, before = connected(args.ecid)
        state['identity'] = before
        save(folder, state)
        attempt = folder / ('diagnostic-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S'))
        attempt.mkdir()
        usb_boot(args.ecid, report, attempt)
        state['phase'] = 'diagnostic_sent'
        save(folder, state)
    elif 'identity' not in state:
        raise ValueError('Resume requires this sessions recorded DFU identity.')
    ssh_logs = folder / ('ssh-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f'))
    ssh_logs.mkdir()
    link = Native15Link(ssh_logs, state['identity'], require_ecid=True, expected_kernel=BASE['kernel_build'], expected_label=BASE_VERSION)
    mounted = False
    try:
        link.connect()
        shell(link, '\n'.join('test -x ' + path for path in ('/usr/bin/tar', '/usr/bin/gzip', '/usr/bin/find', '/sbin/newfs_apfs', '/sbin/mount_apfs', '/sbin/umount', '/sbin/mount', '/bin/cat', '/bin/cp', '/bin/mv', '/bin/sync')))
        prior, meta, native, preboot = discover(link)
        state.update(prior_volumes=sorted(prior), native_volume=native, preboot_device=preboot, volume_metadata=meta)
        shell(link, '/sbin/mount_apfs -o ro ' + shlex.quote(preboot) + ' /mnt6')
        mounted = True
        active = parse_preboot_active(link.call('/bin/cat /mnt6/active').stdout.decode())
        state['preboot_active'] = active
        save(folder, state)
        print('Preboot active directory identified; verifying boot components...', flush=True)
        base = '/mnt6/' + active
        paths = choose_preboot_files(link.call('/usr/bin/find ' + shlex.quote(base) + ' -type f').stdout.decode().splitlines(), base)
        backup_dir = folder / 'preboot-backup'
        backup_dir.mkdir()
        state['backups'], state['preboot_paths'] = {}, paths
        for role, remote in paths.items():
            path = backup_dir / (role + '.img4')
            path.write_bytes(link.call('/bin/cat ' + shlex.quote(remote)).stdout)
            state['backups'][role] = dict(digest(path), path=str(path.resolve()), remote=remote)
        ticket = backup_dir / 'native.im4m'
        run(ROOT / 'tools/img4tool', '-e', backup_dir / 'kernel.img4', '-m', ticket)
        if not ticket.exists() or b'IM4M' not in ticket.read_bytes()[:20]:
            raise ValueError('native kernel IM4M missing')
        state['ticket'] = dict(digest(ticket), path=str(ticket.resolve()))
        state['phase'] = 'preboot_backed_up'
        save(folder, state)
        install_root(link, folder, state, layers, info, prior)
        preboot_install(link, folder, state, paths, components, ticket)
        state['explicit_boot_bundle'] = explicit_boot_bundle(args.assets, state, folder / 'initial-full-boot')
        save(folder, state)
    except BaseException as error:
        state['last_error'] = str(error)
        save(folder, state)
        raise
    finally:
        try:
            if mounted:
                shell(link, '/bin/sync; /sbin/umount /mnt6')
        finally:
            link.close()
    print('System volume and Preboot files written and read back. Enter DFU again and run boot; runtime is not yet verified.')
    return state


def prepare_assets(args):
    from n71_launchd_fix import validate_package, MANIFEST
    validate_package(args.candidate)
    if not (args.assets/'assets.json').exists():
        report=native_assets(args.native,args.assets)
    else:
        report=json.loads((args.assets/'assets.json').read_text())
        verify_base_profile(report)
        verify_records(report['files'])
        verify_records(report['sources'])
    deps=json.loads((args.candidate/'dependencies.json').read_text())
    export=args.assets/('port-components-'+deps['boot_files']['trustcache']['sha256'][:12])
    if export.exists():
        components=json.loads((export/'components.json').read_text())
        for row in components['components'].values():
            checked_file(export,row['file'],row)
    else:
        components=export_components(args.candidate,export)
    report.update(port_components=components,port_components_directory=export.name,
                  system_candidate=str(args.candidate.resolve()),
                  launchd_signature_repair=dict(digest(args.candidate/MANIFEST),file=MANIFEST))
    write_json(args.assets/'assets.json',report)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('setup','fetch','fetch-official','build-official','build-firmware','import-firmware',
                        'build','check','install','boot','prepare-boot','status','rollback'))
    parser.add_argument('--ecid',type=lambda value:int(value,0))
    parser.add_argument('--session-name',default='main')
    parser.add_argument('--assets',type=Path,default=ASSETS)
    parser.add_argument('--candidate',type=Path,default=CANDIDATE,
                        help='prepared stable N71 payload directory (local input)')
    parser.add_argument('--native',type=Path,default=NATIVE)
    parser.add_argument('--firmware',type=Path,help='local .n71fw bundle')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--firmware-dir',type=Path,default=ROOT/'firmware')
    parser.add_argument('--work',type=Path,help='official-build scratch and verified image cache')
    parser.add_argument('--install-ack',action='store_true',help='acknowledge NAND/Preboot writes')
    parser.add_argument('--resume-sshrd',action='store_true')
    parser.add_argument('--json',action='store_true')
    parser.add_argument('--boot-wait',type=int,default=60)
    serial=parser.add_mutually_exclusive_group()
    serial.add_argument('--serial',action='store_true',default=None)
    serial.add_argument('--no-serial',dest='serial',action='store_false')
    parser.add_argument('--serial-port')
    parser.add_argument('--serial-tail-seconds',type=int,default=0)
    args=parser.parse_args()
    if not 0<=args.serial_tail_seconds<=60:
        parser.error('--serial-tail-seconds must be between 0 and 60')
    with operation_lock():
        if args.action=='setup':
            result=setup()
        elif args.action=='fetch':
            result=fetch_base(args.native)
        elif args.action=='fetch-official':
            from official_inputs import fetch_all
            result=fetch_all(args.firmware_dir)
        elif args.action=='build-official':
            from official_build import build_official
            result=build_official(args.firmware_dir,args.output or args.candidate,args.work)
        elif args.action=='build-firmware':
            if not args.output:parser.error('build-firmware requires --output')
            from firmware_bundle import build_bundle
            result=build_bundle(args.candidate,args.output)
        elif args.action=='import-firmware':
            if not args.firmware:parser.error('import-firmware requires --firmware')
            from firmware_bundle import import_bundle
            result=import_bundle(args.firmware,args.candidate)
        elif args.action=='build':
            result=prepare_assets(args)
        elif args.action=='check':
            from n71_launchd_fix import validate_package
            validate_package(args.candidate)
            _,_,parts=load_candidate(args.candidate)
            info=validate_layers(system_layers(args.candidate,parts))
            result={'target':TARGET,'payload_verified':True,'system_layers':info,
                    'assets_verified':False,'device_modified':False}
            if (args.assets/'assets.json').exists():
                report=json.loads((args.assets/'assets.json').read_text())
                verify_base_profile(report);verify_records(report['files']);verify_records(report['sources'])
                component_export_directory(args.assets,report)
                result['assets_verified']=True
        else:
            if args.ecid is None:parser.error('--ecid is required')
            folder,state=session(args.ecid,args.session_name)
            if args.action=='status':
                result=state
            elif args.action=='install':
                if not args.install_ack:
                    raise ValueError('Installation writes NAND and Preboot; --install-ack is required')
                from firmware_bundle import import_bundle,require_device
                if args.firmware:
                    import_bundle(args.firmware,args.candidate)
                require_device(args.candidate,args.ecid)
                if not (args.assets/'assets.json').exists():prepare_assets(args)
                result=install(args,folder,state)
            elif args.action=='rollback':
                result=rollback(args,folder,state)
            else:
                if state.get('phase')!='installed':
                    raise ValueError('No completed installation for this ECID/session')
                attempt=folder/('full-boot-'+datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f'))
                port=select_serial_port(args.serial_port,enabled=args.serial)
                if port:print('DCSD port: '+port+'; enabling serial=3.',flush=True)
                bundle=explicit_boot_bundle(args.assets,state,attempt/'components',serial=bool(port or args.serial))
                state['prepared_boot_bundle' if args.action=='prepare-boot' else 'explicit_boot_bundle']=bundle
                save(folder,state)
                if args.action=='prepare-boot':
                    result={'prepared':True,'bundle':str(attempt/'components/bundle.json'),'device_modified':False}
                else:
                    state.pop('last_boot_observation',None);state.pop('last_boot_error',None)
                    state.pop('display_observation',None)
                    state.update(last_boot_transfer=str(attempt),last_boot_status='transferring',runtime_verified=False)
                    save(folder,state)
                    try:
                        with capture_serial(attempt,port) as capture:
                            if capture:state['last_serial_capture']=capture;save(folder,state)
                            usb_boot(args.ecid,bundle,attempt,nand=True)
                            state['last_boot_status']='bootx_sent_runtime_unconfirmed';save(folder,state)
                            observation=observe_system_boot(args.ecid,attempt,max(0,args.boot_wait),serial_log=capture['path'] if capture else None)
                            state['last_boot_observation']=observation
                            state['runtime_verified']=observation['confirmed']
                            state['last_boot_status']='kernel_panic' if observation.get('panic') else ('target_system_services_verified' if observation['confirmed'] else 'bootx_sent_runtime_unconfirmed')
                            if capture and observation['confirmed'] and args.serial_tail_seconds:
                                print(f'Continuing DCSD capture for {args.serial_tail_seconds} seconds...',flush=True)
                                time.sleep(args.serial_tail_seconds)
                                state['last_serial_capture']['tail_seconds']=args.serial_tail_seconds
                        if capture:
                            state['last_serial_capture']['bytes']=Path(capture['path']).stat().st_size
                            print('DCSD log saved: '+capture['path'],flush=True)
                    except BaseException as error:
                        state.update(last_boot_status='failed_or_interrupted',last_boot_error=str(error),runtime_verified=False)
                        raise
                    finally:save(folder,state)
                    result=state
        if args.action=='boot':
            print('Boot state: '+result.get('last_boot_status','unknown'))
            print('Session: '+str(folder))
            if not result.get('runtime_verified'):
                print('Live boot unconfirmed. Inspect the display and saved logs.')
                raise SystemExit(4 if result.get('last_boot_status')=='kernel_panic' else 3)
        if args.json or args.action!='boot':
            print(json.dumps(result,ensure_ascii=False,indent=2))




def rollback(args, folder, state):
    if not args.install_ack or not state.get('backups') or not state.get('identity'):
        raise ValueError('rollback requires --install-ack and this session’s verified backups')
    verify_records(state['backups'])
    report = json.loads((args.assets / 'assets.json').read_text())
    attempt = folder / ('rollback-sshrd-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S'))
    attempt.mkdir()
    usb_boot(args.ecid, report, attempt)
    ssh_logs = folder / ('rollback-ssh-' + datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f'))
    ssh_logs.mkdir()
    with Native15Link(ssh_logs, state['identity'], require_ecid=True, expected_kernel=BASE['kernel_build'], expected_label=BASE_VERSION) as link:
        dev = state['preboot_device']
        meta = volume_metadata(link)
        if meta.get(dev, {}).get('role') != 16:
            raise ValueError('recorded Preboot volume identity changed')
        shell(link, '/bin/mkdir -p /mnt6; test -z "$(/sbin/mount | /usr/bin/grep \' on /mnt6 \')"; /sbin/mount_apfs ' + shlex.quote(dev) + ' /mnt6')
        try:
            # Validate every current file before restoring any of them.
            for role, row in state['backups'].items():
                actual = hashlib.sha256(link.call('/bin/cat ' + shlex.quote(row['remote'])).stdout).hexdigest()
                accepted = {row['sha256'], state.get('replacements', {}).get(role + '.img4', {}).get('sha256')}
                if actual not in accepted:
                    raise ValueError('Preboot changed outside this session; refusing rollback')
            for role, row in state['backups'].items():
                remote = row['remote']
                stream(link, '/bin/cat > ' + shlex.quote(remote + '.surreal-mini4-rollback'), Path(row['path']), folder, 'rollback-' + role)
                staged = link.call('/bin/cat ' + shlex.quote(remote + '.surreal-mini4-rollback')).stdout
                if hashlib.sha256(staged).hexdigest() != row['sha256']:
                    raise ValueError('rollback staging readback failed')
                shell(link, '/bin/mv -f ' + shlex.quote(remote + '.surreal-mini4-rollback') + ' ' + shlex.quote(remote))
                if hashlib.sha256(link.call('/bin/cat ' + shlex.quote(remote)).stdout).hexdigest() != row['sha256']:
                    raise ValueError('rollback live readback failed')
            state['phase'] = 'preboot_restored'
            save(folder, state)
        finally:
            shell(link, '/bin/sync; /sbin/umount /mnt6')
    return state


if __name__=='__main__':
    try:main()
    except (OSError,ValueError,KeyError,RuntimeError,subprocess.SubprocessError) as error:
        raise SystemExit('Stopped: '+str(error))
    except KeyboardInterrupt:raise SystemExit('Interrupted; existing state and backups were retained.')
