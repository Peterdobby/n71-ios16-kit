import argparse
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import n71_backend as mini
import n71_assets as assets

BASE = '/mnt6/12345678-1234-1234-1234-123456789ABC'
PATHS = [BASE + '/System/Library/Caches/com.apple.kernelcaches/kernelcache',
         BASE + '/usr/standalone/firmware/FUD/DeviceTree.img4',
         BASE + '/usr/standalone/firmware/FUD/StaticTrustCache.img4']


class SelectionTests(unittest.TestCase):
    def test_live_preboot_paths_are_selected_under_active_uuid(self):
        result = mini.choose_preboot_files(PATHS + ['/mnt6/other/DeviceTree.img4'], BASE)
        self.assertEqual(set(result), {'kernel', 'devicetree', 'trustcache'})
        self.assertTrue(all(p.startswith(BASE + '/') for p in result.values()))

    def test_ambiguous_trust_cache_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'trustcache'):
            mini.choose_preboot_files(PATHS + [BASE + '/other/StaticTrustCache.img4'], BASE)

    def test_missing_tree_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'devicetree'):
            mini.choose_preboot_files([p for p in PATHS if 'DeviceTree' not in p], BASE)

    def test_bad_active_uuid_and_escaping_paths_are_rejected(self):
        with self.assertRaises(ValueError):
            mini.choose_preboot_files(PATHS, '/mnt6/../../elsewhere')
        with self.assertRaises(ValueError):
            mini.choose_preboot_files([p.replace('/FUD/', '/FUD/../../') if 'DeviceTree' in p else p for p in PATHS], BASE)

    def test_ecid_and_named_session_are_separate(self):
        with tempfile.TemporaryDirectory() as temp, patch.object(mini, 'ROOT', Path(temp)):
            first, state = mini.session(123, 'main')
            mini.save(first, dict(state, phase='installed'))
            second, state2 = mini.session(123, 'retry')
            third, state3 = mini.session(456, 'main')
            self.assertNotEqual(first, second)
            self.assertNotEqual(first, third)
            self.assertNotIn('phase', state2)
            self.assertNotIn('phase', state3)
            with self.assertRaises(ValueError):
                mini.session(123, '../escape')

    def test_install_ack_is_checked_before_usb_or_payload(self):
        args = argparse.Namespace(install_ack=False)
        with patch.object(mini, 'load_candidate') as candidate, patch.object(mini, 'usb_boot') as usb:
            with self.assertRaisesRegex(ValueError, 'install-ack'):
                mini.install(args, Path('/unused'), {})
            candidate.assert_not_called()
            usb.assert_not_called()

    def test_rejects_old_19g71_before_creating_any_volume(self):
        class Link:
            def __init__(self): self.commands = []
            def call(self, command, **kwargs):
                self.commands.append(command)
                data = plistlib.dumps({'ProductVersion': '15.6', 'ProductBuildVersion': '19G71'}) if command.startswith('/bin/cat') else b''
                return subprocess.CompletedProcess([], 0, stdout=data, stderr=b'')
        link = Link()
        meta = {'/dev/disk1s1': {'role': 1, 'name': 'System', 'encrypted': False},
                '/dev/disk1s4': {'role': 16, 'name': 'Preboot', 'encrypted': False}}
        with patch.object(mini, 'volume_list', return_value=set(meta)), patch.object(mini, 'volume_metadata', return_value=meta):
            with self.assertRaisesRegex(ValueError, '19H422'):
                mini.discover(link)
        self.assertFalse(any('newfs_apfs' in c or 'apfs_deletefs' in c for c in link.commands))

    def test_existing_mini4_volume_is_not_deleted_or_overwritten(self):
        meta = {'/dev/disk1s7': {'role': 1, 'name': mini.LABEL, 'encrypted': False}}
        with patch.object(mini, 'volume_list', return_value=set(meta)), patch.object(mini, 'volume_metadata', return_value=meta):
            with self.assertRaisesRegex(ValueError, 'already exists'):
                mini.discover(None)

    def test_boot_bundle_rejects_fixed_or_shell_root_arguments(self):
        for value in ('disk1s0', 'disk1s7; reboot', '/dev/disk1s7', 'rd=disk1s7'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                assets.local_loaders(Path('/unused'), Path('/unused'), value, Path('/unused'))

    def test_tampered_asset_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            file = Path(temp) / 'iBEC.img4'
            file.write_bytes(b'original')
            rows = assets.records(Path(temp), ['iBEC.img4'])
            file.write_bytes(b'tampered')
            with self.assertRaisesRegex(ValueError, 'asset changed'):
                assets.verify_records(rows)

    def test_just_boot_uses_only_local_loaders(self):
        # Return before any device-tree/trust/kernel/ramdisk USB transfers.
        cp = subprocess.CompletedProcess([], 0)
        identity = {'pwned': True}
        with tempfile.TemporaryDirectory() as temp, patch.object(mini, 'check_tools'), patch.object(mini, 'verify_records'), patch.object(mini, 'connected', return_value=('/fake/irecovery', identity)), patch.object(mini.time, 'sleep'), patch.object(mini, 'run_live_command', return_value=0) as run:
            mini.usb_boot(123, {'base_system': {'version':'15.8.8','build':'19H422','board':'n71ap'}, 'files': {'iBSS.img4': {'path': '/iBSS'}, 'iBEC.img4': {'path': '/iBEC'}}}, Path(temp), local=True)
            calls = [list(map(str, call.args[0])) for call in run.call_args_list]
            uploads = [c[-1] for c in calls if '-f' in c]
            self.assertEqual(uploads, ['/iBSS', '/iBEC'])
            self.assertFalse(any('turdus' in ' '.join(c) or 'bootx' in c for c in calls))

    def test_mini4_is_default_launcher(self):
        launcher = Path(__file__).resolve().parents[1] / 'n71.sh'
        self.assertIn('n71_backend.py', launcher.read_text())
        self.assertNotIn('n71_firmware.py', launcher.read_text())

    def test_accepts_15_8_8_live_system_volume(self):
        class Link:
            def call(self, command, **kwargs):
                data = plistlib.dumps({'ProductVersion': '15.8.8', 'ProductBuildVersion': '19H422'}) if command.startswith('/bin/cat') else b''
                return subprocess.CompletedProcess([], 0, stdout=data, stderr=b'')
        meta = {'/dev/disk1s1': {'role': 1, 'name': 'System', 'encrypted': False},
                '/dev/disk1s4': {'role': 16, 'name': 'Preboot', 'encrypted': False}}
        with patch.object(mini, 'volume_list', return_value=set(meta)), patch.object(mini, 'volume_metadata', return_value=meta):
            self.assertEqual(mini.discover(Link())[2:], ('/dev/disk1s1', '/dev/disk1s4'))

    def test_15_8_8_manifest_rejects_old_build_and_wrong_chip(self):
        manifest = {'SupportedProductTypes':['iPhone8,1'], 'ProductVersion':'15.8.8', 'ProductBuildVersion':'19H422',
            'BuildIdentities':[{'ApChipID':'0x8000', 'ApBoardID':'0x04', 'Info':{'DeviceClass':'n71ap', 'RestoreBehavior':'Erase'}}]}
        self.assertEqual(assets.base_manifest(plistlib.dumps(manifest))[1]['ApChipID'], '0x8000')
        manifest['ProductVersion']='15.6'
        with self.assertRaises(ValueError): assets.base_manifest(plistlib.dumps(manifest))
        manifest['ProductVersion']='15.8.8'
        manifest['BuildIdentities'][0]['ApChipID']='0x8003'
        with self.assertRaises(ValueError): assets.base_manifest(plistlib.dumps(manifest))

    def test_old_loader_profile_cannot_be_reused(self):
        with self.assertRaisesRegex(ValueError, '15.8.8'):
            assets.verify_base_profile({'base_system':{'version':'15.6','build':'19G71','board':'n71ap'}})
        assets.verify_base_profile({'base_system':{'version':'15.8.8','build':'19H422','board':'n71ap'}})

    def test_shell_menu_loops_and_changes_session_without_device_access(self):
        launcher = Path(__file__).resolve().parents[1] / 'n71.sh'
        cp = subprocess.run(['/bin/bash', str(launcher)], input='bad\n9\nretry2\n0\n', capture_output=True, text=True, timeout=10)
        self.assertEqual(cp.returncode, 0)
        self.assertIn('15.8.8 (19H422)', cp.stdout)
        self.assertIn('Unknown option', cp.stdout)
        self.assertIn('Session: retry2', cp.stdout)

    def test_shell_preserves_argument_boundaries(self):
        import os
        launcher = Path(__file__).resolve().parents[1] / 'n71.sh'
        with tempfile.TemporaryDirectory() as temp:
            capture = Path(temp) / 'args.json'
            fake = Path(temp) / 'python shim'
            fake.write_text('#!' + sys.executable + '\nimport os,json,sys\nopen(os.environ["N71_CAPTURE"],"w").write(json.dumps(sys.argv[1:]))\n')
            fake.chmod(0o755)
            env=dict(os.environ, N71_PYTHON=str(fake), N71_CAPTURE=str(capture))
            cp=subprocess.run(['/bin/bash',str(launcher),'build','--assets', '/path with spaces'],env=env,capture_output=True,timeout=10)
            self.assertEqual(cp.returncode,0)
            self.assertEqual(json.loads(capture.read_text())[1:],['build','--assets','/path with spaces'])


    def test_bad_download_hash_preserves_partial_and_never_publishes_ipsw(self):
        with tempfile.TemporaryDirectory() as temp:
            destination=Path(temp)/'native.ipsw'
            destination.with_suffix('.ipsw.part').write_bytes(b'bad')
            profile=dict(assets.BASE, size=3, sha256='0'*64)
            with patch.object(assets,'BASE',profile), patch.object(assets.subprocess,'run') as download:
                with self.assertRaisesRegex(ValueError,'SHA-256'):
                    assets.fetch_base(destination)
                download.assert_not_called()
            self.assertFalse(destination.exists())
            self.assertEqual(destination.with_suffix('.ipsw.part').read_bytes(), b'bad')


    def test_actual_19h422_preboot_active_hash_and_uuid_are_supported(self):
        actual = '0123456789ABCDEF0123456789ABCDEF01234567'
        self.assertEqual(mini.parse_preboot_active(actual + '\n'), actual)
        base = '/mnt6/' + actual
        selected = mini.choose_preboot_files([p.replace(BASE, base) for p in PATHS], base)
        self.assertEqual(len(selected), 3)
        self.assertEqual(mini.parse_preboot_active(BASE.removeprefix('/mnt6/')), BASE.removeprefix('/mnt6/'))
        for bad in ('../' + actual, actual + '/other', actual + '\nother', 'A' * 39, 'G' * 40, actual + '\x00'):
            with self.subTest(bad=bad), self.assertRaises(ValueError): mini.parse_preboot_active(bad)

    def test_native_progress_is_displayed_and_logged_with_carriage_returns(self):
        import contextlib,io
        with tempfile.TemporaryDirectory() as temp:
            log=Path(temp)/'transfer.log'
            output=io.StringIO()
            with contextlib.redirect_stdout(output):
                code=mini.run_live_command([sys.executable,'-c','import sys;sys.stdout.write("\\r[====] 50.0%\\r[========] 100.0%\\n");sys.stdout.flush()'],log,5)
            self.assertEqual(code,0)
            self.assertIn('50.0%',output.getvalue())
            self.assertIn('100.0%',output.getvalue())
            self.assertIn(b'\r',log.read_bytes())

    def test_progress_failure_and_timeout_are_not_reported_as_success(self):
        import contextlib,io
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            log=Path(temp)/'failure.log'
            self.assertEqual(mini.run_live_command([sys.executable,'-c','raise SystemExit(7)'],log,5),7)
            with self.assertRaises(subprocess.TimeoutExpired):
                mini.run_live_command([sys.executable,'-c','import time;time.sleep(5)'],log,0.1)

    def test_shell_install_confirmation_accepts_y_and_rejects_n(self):
        import os
        launcher=Path(__file__).resolve().parents[1]/'n71.sh'
        with tempfile.TemporaryDirectory() as temp:
            capture=Path(temp)/'actions'
            fake=Path(temp)/'fake-python'
            fake.write_text('#!' + sys.executable + '\nimport sys,os\nif len(sys.argv)>2 and sys.argv[2]=="install":open(os.environ["N71_CAPTURE"],"a").write(" ".join(sys.argv[2:])+"\\n")\n')
            fake.chmod(0o755)
            env=dict(os.environ,N71_PYTHON=str(fake),N71_CAPTURE=str(capture))
            for answer,expected in (('N',False),('Y',True)):
                if capture.exists():capture.unlink()
                result=subprocess.run(['/bin/bash',str(launcher)],input='5\n0x123\n'+answer+'\n\n0\n',text=True,capture_output=True,env=env,timeout=10)
                self.assertEqual(result.returncode,0)
                self.assertEqual(capture.exists(),expected)
                self.assertIn('[Y/N]',result.stdout)
                self.assertNotIn('Type INSTALL',result.stdout)
                self.assertNotIn('mini4 route',result.stdout)
            capture.unlink()
            result=subprocess.run(['/bin/bash',str(launcher)],input='C\n0x123\nY\n\n0\n',text=True,capture_output=True,env=env,timeout=10)
            self.assertEqual(result.returncode,0)
            self.assertIn('--resume-sshrd',capture.read_text())


class CommitTests(unittest.TestCase):
    def test_staging_mismatch_prevents_all_live_preboot_replacements(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            components = {}
            for role in ('kernel', 'devicetree', 'trustcache'):
                file = folder / (role + '.input')
                file.write_bytes(b'payload')
                components[role] = file
            calls = []
            class Link:
                def call(self, command, **kwargs):
                    calls.append(command)
                    return subprocess.CompletedProcess([], 0, stdout=b'corrupted staging', stderr=b'')
            def package(*args):
                args = list(args)
                if '-o' in args:
                    Path(args[args.index('-o') + 1]).write_bytes(b'personalized')
                if '-p' in args:
                    Path(args[args.index('-p') + 1]).write_bytes(b'payload')
            paths = dict(zip(('kernel', 'devicetree', 'trustcache'), PATHS))
            with patch.object(mini, 'normalize', return_value=(b'payload', 'old')), patch.object(mini, 'run', side_effect=package), patch.object(mini, 'stream'):
                with self.assertRaisesRegex(ValueError, 'staging readback'):
                    mini.preboot_install(Link(), folder, {}, paths, components, folder / 'ticket')
            self.assertFalse(any('/bin/mv' in command for command in calls))


if __name__ == '__main__':
    unittest.main()
