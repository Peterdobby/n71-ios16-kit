import hashlib
import io
import json
from pathlib import Path
import plistlib
import struct
import sys
import tarfile
import tempfile
import unittest
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import n71_restore_package as package
from build_n71_ipsw import validate_layers


def payload(tag, data=b'firmware'):
    return package.der(0x30, package.der(0x16, b'IM4P') + package.der(0x16, tag)
                       + package.der(0x16, b'test') + package.der(4, data))


def personalized(data):
    return package.der(0x30, package.der(0x16, b'IMG4') + data
                       + package.der(0xa0, b'old-device-ticket'))


class EnvelopeTests(unittest.TestCase):
    def test_normalize_preserves_compressed_payload_and_trailer(self):
        original = payload(b'rkrn', b'complzss\0data\0watchtower')
        normalized, tag = package.normalize(personalized(original), b'krnl')
        self.assertEqual(tag, 'rkrn')
        self.assertEqual(package.im4p(normalized)[1][3][1], b'complzss\0data\0watchtower')
        self.assertNotIn(b'old-device-ticket', normalized)
        self.assertEqual(package.im4p(normalized, b'krnl')[0], normalized)

    def test_wrong_component_type_rejected(self):
        with self.assertRaises(ValueError):
            package.normalize(payload(b'rtsc'), b'krnl')

    def test_trailing_or_truncated_der_rejected(self):
        for data in (payload(b'krnl') + b'junk', payload(b'krnl')[:-1], b'0\x80'):
            with self.subTest(data=data), self.assertRaises(ValueError):
                package.im4p(data)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.candidate = self.root / 'candidate'
        self.candidate.mkdir()
        boot = self.candidate / 'boot'
        boot.mkdir()
        entries = bytes.fromhex('11' * 20) + bytes((2, 0, 0, 0))
        raw_trust = struct.pack('<I16sI', 2, b'0' * 16, 1) + entries
        dependencies = {'boot_files': {}, 'trust_contents': {'trustcache': {'required_cdhashes': ['11' * 20]}}}
        for role, tag in [('kernel', b'rkrn'), ('devicetree', b'rdtr'), ('trustcache', b'rtsc'), ('sep', b'rsep')]:
            p = boot / (role + '.img4')
            p.write_bytes(personalized(payload(tag, raw_trust if role == 'trustcache' else b'test')))
            dependencies['boot_files'][role] = dict(package.digest(p), file='boot/' + p.name)
        (self.candidate / 'dependencies.json').write_text(json.dumps(dependencies))
        (self.candidate / 'install-contract.json').write_text(json.dumps({
            'system_payload_sequence': ['rootfs.tar.gz', 'runtime-overlay.tar.gz']}))
        receipt = {'schema': 'surrealra1n.n71.stage18u-userspace/v1', 'target': package.TARGET,
                   'profile': '18u', 'files': {name: package.digest(self.candidate / name)
                                             for name in ('dependencies.json', 'install-contract.json')}}
        (self.candidate / 'receipt.json').write_text(json.dumps(receipt))

    def test_real_export_contract_consumed(self):
        result = package.export_components(self.candidate, self.root / 'out')
        self.assertEqual(result['trust_entries'], 1)
        self.assertTrue(result['payload_bytes_preserved'])
        self.assertFalse(result['restore_verified'])

    def test_tampered_boot_rejected(self):
        (self.candidate / 'boot/kernel.img4').write_bytes(b'tampered')
        with self.assertRaisesRegex(ValueError, 'receipt mismatch'):
            package.export_components(self.candidate, self.root / 'out')

    def test_wrong_board_rejected(self):
        path = self.candidate / 'receipt.json'
        receipt = json.loads(path.read_text())
        receipt['target'] = dict(package.TARGET, board='n71map')
        path.write_text(json.dumps(receipt))
        with self.assertRaises(ValueError):
            package.export_components(self.candidate, self.root / 'out')

    def test_source_receipt_cannot_escape_candidate(self):
        outside = self.root / 'outside'
        outside.write_text('data')
        with self.assertRaises(ValueError):
            package.checked_file(self.candidate, '../outside', package.digest(outside))


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def layer(self, entries, name='root.tar.gz'):
        path = self.root / name
        with tarfile.open(path, 'w:gz') as archive:
            for item in entries:
                archive.addfile(item, io.BytesIO(b'x' * item.size) if item.isfile() else None)
        return path

    def test_tar_owner_and_hardlink_compatible(self):
        file = tarfile.TarInfo('usr/bin/test')
        file.size = 3
        link = tarfile.TarInfo('usr/bin/alias')
        link.type, link.linkname = tarfile.LNKTYPE, file.name
        self.assertEqual(validate_layers([self.layer([file, link])])['uncompressed_bytes'], 3)

    def test_tar_traversal_rejected(self):
        with self.assertRaises(ValueError):
            validate_layers([self.layer([tarfile.TarInfo('../escape')])])

    def test_symlink_parent_rejected(self):
        link = tarfile.TarInfo('directory')
        link.type, link.linkname = tarfile.SYMTYPE, '/tmp'
        with self.assertRaises(ValueError):
            validate_layers([self.layer([link, tarfile.TarInfo('directory/file')])])

    def test_device_node_rejected(self):
        node = tarfile.TarInfo('device')
        node.type = tarfile.CHRTYPE
        with self.assertRaises(ValueError):
            validate_layers([self.layer([node])])

    def test_zip_stream_replacements_and_metadata(self):
        native = self.root / 'native.ipsw'
        components = {key: {'Info': {'Path': key + '.bin'}, 'Digest': b'original-signed-digest'}
                      for key in ['OS', 'KernelCache', 'RestoreDeviceTree', 'StaticTrustCache',
                                  'SEP', 'RestoreRamDisk', 'RestoreTrustCache', 'iBoot']}
        components['RestoreKernelCache'] = components['KernelCache']
        components['RestoreSEP'] = components['SEP']
        identity = {'ApChipID': '0x8000', 'ApBoardID': '0x04',
                    'Info': {'DeviceClass': 'n71ap', 'RestoreBehavior': 'Erase'}, 'Manifest': components}
        manifest = {'SupportedProductTypes': ['iPhone8,1'], 'ProductVersion': '15.8.8',
                    'ProductBuildVersion': '19H422', 'BuildIdentities': [identity]}
        with zipfile.ZipFile(native, 'w') as source:
            source.writestr('BuildManifest.plist', plistlib.dumps(manifest))
            source.writestr('Restore.plist', plistlib.dumps({'ProductVersion': '15.8.8'}))
            source.writestr('unchanged-baseband.bbfw', b'native baseband')
            for name in {p['Info']['Path'] for p in components.values()}:
                source.writestr(name, b'original component')
        artifacts = {}
        for role, tag in [('kernel', b'krnl'), ('devicetree', b'dtre'), ('trustcache', b'trst'),
                          ('sep', b'sepi'), ('ramdisk', b'rdsk'), ('iboot', b'ibot'),
                          ('restore_trustcache', b'rtsc'), ('rootfs', None)]:
            file = self.root / role
            file.write_bytes(payload(tag) if tag else b'new rootfs')
            artifacts[role] = file
        output = self.root / 'custom.ipsw'
        result = package.pack_ipsw(native, artifacts, output, system_partition_mib=12000)
        self.assertTrue(result['zip_crc_verified'])
        self.assertFalse(result['restore_verified'])
        with zipfile.ZipFile(output) as custom:
            self.assertEqual(custom.read('OS.bin'), b'new rootfs')
            self.assertEqual(custom.read('unchanged-baseband.bbfw'), b'native baseband')
            built = plistlib.loads(custom.read('BuildManifest.plist'))
            self.assertEqual(built['ProductBuildVersion'], '20C65')
            self.assertEqual(built['BuildIdentities'][0]['Info']['MinimumSystemPartition'], 12000)
            self.assertEqual(built['BuildIdentities'][0]['Manifest']['OS']['Digest'], b'original-signed-digest')
        before = output.read_bytes()
        with self.assertRaises(FileExistsError):
            package.pack_ipsw(native, artifacts, output, system_partition_mib=12000)
        self.assertEqual(output.read_bytes(), before)
        # A raw personalized IMG4 must not accidentally be shipped as a restore IM4P.
        artifacts['kernel'].write_bytes(personalized(payload(b'krnl')))
        with self.assertRaises(ValueError):
            package.pack_ipsw(native, artifacts, self.root / 'bad.ipsw', system_partition_mib=12000)


if __name__ == '__main__':
    unittest.main()
