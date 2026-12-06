"""Verify the installed-system boot contract without USB or NAND writes."""
import contextlib
import io
import json
from pathlib import Path
import plistlib
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import n71_backend as kit


def full_bundle(ecid=123):
    return {'mode':'explicit-nand', 'ecid':ecid, 'localboot':False, 'ramdisk':False,
            'root_device':'disk1s8', 'bootargs':'rd=disk1s8 wlan.dk=0 wlan.pcie.useOLYHALDriver=0 surreal_epoch=1796540000', 'base_system':{'version':'15.8.8','build':'19H422','board':'n71ap'},
            'files':{name+'.img4':{'path':'/'+name+'.img4','size':1024}
                     for name in ('iBSS','iBEC','devicetree','sep','trustcache','kernel')}}


class CompleteBootTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.folder=Path(self.temp.name)
        self.calls=[]

    def boot(self, fail_kernel=False, recovery_mode='Recovery'):
        def execute(command,*_):
            command=list(map(str,command));self.calls.append(command)
            return 7 if fail_kernel and command[-1]=='/kernel.img4' else 0
        with patch.object(kit,'check_tools'), patch.object(kit,'verify_records'), patch.object(kit,'connected',return_value=('/irecovery',{'pwned':True})), patch.object(kit,'identity',return_value={'board':'n71ap','mode':recovery_mode}), patch.object(kit,'run_live_command',side_effect=execute), patch.object(kit.time,'sleep'), contextlib.redirect_stdout(io.StringIO()) as output:
            kit.usb_boot(123,full_bundle(),self.folder,nand=True)
        return output.getvalue()

    def test_all_six_components_and_bootx_are_sent(self):
        text=self.boot()
        uploads=[c[-1] for c in self.calls if '-f' in c]
        commands=[c[-1] for c in self.calls if '-c' in c]
        self.assertEqual(uploads,['/iBSS.img4','/iBEC.img4','/devicetree.img4','/sep.img4','/trustcache.img4','/kernel.img4'])
        self.assertEqual(commands,['devicetree','rsepfirmware','firmware','bootx'])
        self.assertIn('[6/6]',text)
        self.assertNotIn('/ramdisk.img4',uploads)
        self.assertFalse(json.loads((self.folder/'transfers.json').read_text())['runtime_verified'])

    def test_failed_kernel_upload_prevents_bootx(self):
        with self.assertRaises(RuntimeError):self.boot(fail_kernel=True)
        self.assertFalse(any(c[-1]=='bootx' for c in self.calls))
        self.assertEqual(json.loads((self.folder/'transfers.json').read_text())['events'][-1]['status'],'failed_or_interrupted')

    def test_missing_recovery_receiver_stops_after_loaders(self):
        with self.assertRaisesRegex(ValueError,'component receive mode'):self.boot(recovery_mode='DFU')
        self.assertEqual([c[-1] for c in self.calls if '-f' in c],['/iBSS.img4','/iBEC.img4'])

    def test_default_boot_uses_full_chain_and_unconfirmed_exit_code(self):
        state={'phase':'installed','ecid':123}
        with patch.object(sys,'argv',['kit','boot','--ecid','123','--boot-wait','0']), patch.object(kit,'operation_lock',return_value=contextlib.nullcontext()), patch.object(kit,'session',return_value=(self.folder,state)), patch.object(kit,'select_serial_port',return_value=None), patch.object(kit,'explicit_boot_bundle',return_value=full_bundle()), patch.object(kit,'usb_boot') as boot, patch.object(kit,'observe_system_boot',return_value={'confirmed':False}) as observe, contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit) as error:kit.main()
            self.assertEqual(error.exception.code,3)
            self.assertTrue(boot.call_args.kwargs['nand'])
            self.assertNotIn('local',boot.call_args.kwargs)
            observe.assert_called_once()
            self.assertFalse(state['runtime_verified'])
            self.assertIn('Live boot unconfirmed',output.getvalue())

    def test_default_boot_failure_never_runs_runtime_success_check(self):
        state={'phase':'installed','ecid':123}
        with patch.object(sys,'argv',['kit','boot','--ecid','123']), patch.object(kit,'operation_lock',return_value=contextlib.nullcontext()), patch.object(kit,'session',return_value=(self.folder,state)), patch.object(kit,'select_serial_port',return_value=None), patch.object(kit,'explicit_boot_bundle',return_value=full_bundle()), patch.object(kit,'usb_boot',side_effect=RuntimeError('USB failed')), patch.object(kit,'observe_system_boot') as observe:
            with self.assertRaises(RuntimeError):kit.main()
            observe.assert_not_called()
            self.assertFalse(state['runtime_verified'])
            self.assertEqual(state['last_boot_status'],'failed_or_interrupted')


class RuntimeConfirmationTests(unittest.TestCase):
    def observe(self, version='16.2', build='20C65', ecid=123):
        with tempfile.TemporaryDirectory() as temp:
            fields={'ProductType':'iPhone8,1','ProductVersion':version,'BuildVersion':build,'UniqueChipID':ecid}
            def run(command,**_):
                return subprocess.CompletedProcess([],0,stdout='device\n' if '-l' in command else plistlib.dumps(fields),stderr=b'')
            with patch.object(kit.shutil,'which',side_effect=lambda name:name), patch.object(kit.subprocess,'run',side_effect=run), contextlib.redirect_stdout(io.StringIO()):
                return kit.observe_system_boot(123,Path(temp),0.005)

    def test_same_device_target_os_services_confirmed(self):
        self.assertTrue(self.observe()['confirmed'])

    def test_wrong_ecid_is_not_success(self):
        self.assertFalse(self.observe(ecid=456)['confirmed'])

    def test_original_os_is_not_success(self):
        self.assertFalse(self.observe(version='15.8.8',build='19H422')['confirmed'])

    def test_zero_wait_does_not_claim_success(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            result=kit.observe_system_boot(123,Path(temp),0)
            self.assertFalse(result['confirmed'])

    def test_serial_panic_overrides_pending_usb_state_even_without_wait(self):
        with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
            path=Path(temp)/'serial.raw.log'
            path.write_bytes(b'kernel starts\r\npanic(cpu 0 caller 0x123): CS_KILLED launchd_cache_loader[29] exited -- exit reason namespace 3 subcode 0x2\r\nDebugger message: panic\r\n')
            with patch.object(kit.subprocess,'run') as usb:
                result=kit.observe_system_boot(123,Path(temp),0,serial_log=path)
            self.assertFalse(result['confirmed'])
            self.assertIn('CS_KILLED',result['panic']['summary'])
            usb.assert_not_called()



if __name__=='__main__':unittest.main()
