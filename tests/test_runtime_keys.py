import base64
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess
from nand_link import Native15Link
from runtime_keys import generate,dropbear_key


def strings(data):
    result=[];offset=0
    while offset<len(data):
        size=struct.unpack_from('>I',data,offset)[0];offset+=4
        result.append(data[offset:offset+size]);offset+=size
    if offset!=len(data):raise ValueError('Invalid SSH string encoding')
    return result


class RuntimeKeyTests(unittest.TestCase):
    def test_dropbear_key_uses_e_n_d_p_q_order(self):
        private,public=dropbear_key((12345,17,234,7,11))
        values=strings(private)
        self.assertEqual(values[0],b'ssh-rsa')
        self.assertEqual([int.from_bytes(x,'big') for x in values[1:]],[17,12345,234,7,11])
        self.assertEqual(base64.b64decode(public.split()[1]),private[:sum(4+len(x) for x in values[:3])])

    def test_credentials_are_generated_per_install_and_kept_private(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);a=generate(root/'a');b=generate(root/'b')
            self.assertNotEqual(a['host_public_key'],b['host_public_key'])
            self.assertNotEqual(a['client_key_sha256'],b['client_key_sha256'])
            self.assertEqual(len(strings(Path(a['host_key']).read_bytes())),6)
            self.assertEqual(Path(a['client_key']).stat().st_mode&0o777,0o600)
            self.assertEqual(Path(a['host_key']).stat().st_mode&0o777,0o600)
            self.assertFalse((root/'a/host-rsa.pem').exists())

    def test_existing_credential_directory_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as temp:
            with self.assertRaises(FileExistsError):generate(Path(temp))

    def test_private_readback_is_available_for_validation_but_absent_from_logs(self):
        with tempfile.TemporaryDirectory() as temp:
            link=Native15Link.__new__(Native15Link)
            link.folder=Path(temp);link.call_index=0;link.env=dict(os.environ)
            secret=b'private-key-readback-fixture'
            with patch.object(link,'ssh_args',return_value=['fixture']),patch('nand_link.subprocess.run',
                    return_value=CompletedProcess(['fixture'],0,secret,b'')):
                result=link.call('/bin/cat /mnt8/usr/local/etc/n71-access/hostkey',redact_output=True)
            self.assertEqual(result.stdout,secret)
            log=(Path(temp)/'remote-000.log').read_bytes()
            self.assertNotIn(secret,log)
            self.assertIn(b'<private output omitted>',log)
