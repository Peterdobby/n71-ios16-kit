import tempfile
from pathlib import Path
import unittest
from kernel_delta import write_kernel_delta


class KernelDeltaTests(unittest.TestCase):
    def test_sparse_patch_format_and_chunk_boundary(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);a=bytearray(1024*1024+2);b=bytearray(a)
            b[1]=0x3f;b[-1]=0xaa
            (folder/'a').write_bytes(a);(folder/'b').write_bytes(b)
            result=write_kernel_delta(folder/'a',folder/'b',folder/'delta')
            self.assertEqual(result['changed_bytes'],2)
            self.assertEqual((folder/'delta').read_text(),'#AMFI\n\n0x1 0x00 0x3f\n0x100001 0x00 0xaa\n')

    def test_size_mismatch_does_not_publish_a_patch(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp);(folder/'a').write_bytes(b'a');(folder/'b').write_bytes(b'ab')
            with self.assertRaises(ValueError):write_kernel_delta(folder/'a',folder/'b',folder/'delta')
            self.assertFalse((folder/'delta').exists())

    def test_existing_output_is_preserved(self):
        with tempfile.TemporaryDirectory() as temp:
            folder=Path(temp)
            for name in ['a','b','delta']:(folder/name).write_bytes(b'x')
            with self.assertRaises(FileExistsError):write_kernel_delta(folder/'a',folder/'b',folder/'delta')
            self.assertEqual((folder/'delta').read_bytes(),b'x')
