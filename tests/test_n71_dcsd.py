"""DCSD capture tests use a pseudoterminal, never the connected phone/cable."""
import contextlib
import io
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from n71_dcsd import capture_serial, select_serial_port
import n71_backend as kit
from test_n71_fullboot import full_bundle


class SerialTests(unittest.TestCase):
    def test_only_one_usb_uart_is_auto_selected(self):
        with patch.object(Path,'glob',return_value=iter([Path('/dev/cu.usbserial-fixture')])):
            self.assertEqual(select_serial_port(),'/dev/cu.usbserial-fixture')
        with patch.object(Path,'glob',return_value=iter([])):
            self.assertIsNone(select_serial_port())
        with patch.object(Path,'glob',return_value=iter([])):
            with self.assertRaises(ValueError):select_serial_port(enabled=True)
        with self.assertRaises(ValueError):select_serial_port('/dev/anything',enabled=False)

    def test_capture_is_ready_before_bytes_are_sent_and_child_closes(self):
        master,slave=os.openpty()
        try:
            port=os.ttyname(slave)
            with tempfile.TemporaryDirectory() as temp, contextlib.redirect_stdout(io.StringIO()):
                folder=Path(temp)
                with capture_serial(folder,port) as capture:
                    self.assertTrue((folder/'serial.ready').exists())
                    self.assertTrue(capture['capture_started_before_boot'])
                    data=b'DCSD fixture: rd=disk1s8\r\n'
                    os.write(master,data)
                    deadline=time.monotonic()+2
                    while time.monotonic()<deadline and (folder/'serial.raw.log').stat().st_size<len(data):time.sleep(0.01)
                self.assertEqual((folder/'serial.raw.log').read_bytes(),data)
                self.assertEqual((folder/'serial-capture.stderr.log').read_bytes(),b'')
        finally:
            os.close(master);os.close(slave)

    def test_boot_capture_wraps_usb_transfer_and_observation(self):
        order=[]
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            state={'phase':'installed','ecid':123}
            raw=folder/'serial.raw.log';raw.write_bytes(b'boot log')
            @contextlib.contextmanager
            def capture(*args):
                order.append('capture-ready')
                try:yield {'path':str(raw),'port':'fixture'}
                finally:order.append('capture-stop')
            with patch.object(sys,'argv',['kit','boot','--ecid','123','--serial','--boot-wait','0']), patch.object(kit,'operation_lock',return_value=contextlib.nullcontext()), patch.object(kit,'session',return_value=(folder,state)), patch.object(kit,'select_serial_port',return_value='fixture'), patch.object(kit,'explicit_boot_bundle',return_value=full_bundle()) as prepare, patch.object(kit,'capture_serial',side_effect=capture), patch.object(kit,'usb_boot',side_effect=lambda *a,**k:order.append('USB')), patch.object(kit,'observe_system_boot',side_effect=lambda *a,**k:(order.append('observe') or {'confirmed':False})), contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(SystemExit) as result:kit.main()
                self.assertEqual(result.exception.code,3)
                self.assertTrue(prepare.call_args.kwargs['serial'])
                self.assertEqual(order,['capture-ready','USB','observe','capture-stop'])
                self.assertEqual(state['last_serial_capture']['bytes'],len(b'boot log'))


if __name__=='__main__':unittest.main()
