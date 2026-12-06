import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import firmware_bundle as bundle


class FirmwareBundleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.source=self.root/'source';self.source.mkdir()
        self.contract={'runtime_overlay':{'hostkey_bound_to_historical_ecid':123}}
        (self.source/'install-contract.json').write_text(json.dumps(self.contract))
        (self.source/'nested directory').mkdir()
        (self.source/'nested directory/payload').write_bytes(b'opaque local payload\x00data')

    def make_bundle(self):
        output=self.root/'firmware.n71fw'
        with patch.object(bundle,'validate_package',return_value={'manifest':{}}):
            bundle.build_bundle(self.source,output)
        return output

    def rewrite(self, source, transform):
        with tarfile.open(source) as archive:
            entries=[(item,archive.extractfile(item).read()) for item in archive]
        entries=transform(entries)
        output=self.root/'modified.n71fw'
        with tarfile.open(output,'w') as archive:
            for item,data in entries:
                item.size=len(data);archive.addfile(item,io.BytesIO(data))
        return output

    def test_format_roundtrip_preserves_local_payload_and_binding(self):
        archive=self.make_bundle();destination=self.root/'imported'
        with patch.object(bundle,'validate_package') as validate:
            result=bundle.import_bundle(archive,destination)
            validate.assert_called_once()
        self.assertEqual(result['files_verified'],2)
        self.assertEqual((destination/'nested directory/payload').read_bytes(),b'opaque local payload\x00data')
        self.assertEqual(bundle.binding(destination),123)

    def test_modified_member_is_not_published_as_a_candidate(self):
        archive=self.rewrite(self.make_bundle(),lambda rows:[(item,data[:-1]+b'X') if item.name.endswith('/payload') else (item,data) for item,data in rows])
        destination=self.root/'imported'
        with self.assertRaisesRegex(ValueError,'digest mismatch'):bundle.import_bundle(archive,destination)
        self.assertFalse(destination.exists())

    def test_link_member_is_rejected(self):
        def change(rows):
            item,data=rows[-1];item.type=tarfile.SYMTYPE;item.linkname='/tmp/outside';return rows[:-1]+[(item,b'')]
        archive=self.rewrite(self.make_bundle(),change)
        with self.assertRaises(ValueError):bundle.import_bundle(archive,self.root/'imported')

    def test_missing_member_is_rejected(self):
        archive=self.rewrite(self.make_bundle(),lambda rows:rows[:-1])
        with self.assertRaisesRegex(ValueError,'incomplete'):bundle.import_bundle(archive,self.root/'imported')

    def test_traversing_declaration_is_rejected(self):
        def change(rows):
            item,data=rows[0];manifest=json.loads(data)
            manifest['files']['../outside']={'size':0,'sha256':hashlib.sha256(b'').hexdigest()}
            return [(item,json.dumps(manifest).encode())]+rows[1:]
        archive=self.rewrite(self.make_bundle(),change)
        with self.assertRaises(ValueError):bundle.import_bundle(archive,self.root/'imported')
        self.assertFalse((self.root/'outside').exists())

    def test_wrong_device_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'different device ECID'):bundle.require_device(self.source,456)
        bundle.require_device(self.source,123)

    def test_existing_import_destination_is_preserved(self):
        destination=self.root/'existing';destination.mkdir();(destination/'sentinel').write_text('keep')
        with self.assertRaises(FileExistsError):bundle.import_bundle(self.make_bundle(),destination)
        self.assertEqual((destination/'sentinel').read_text(),'keep')

    def test_experimental_radio_payload_is_not_packaged(self):
        with patch.object(bundle,'validate_package',return_value={'manifest':{'radio_candidate':{}}}):
            with self.assertRaisesRegex(ValueError,'Experimental radio'):
                bundle.build_bundle(self.source,self.root/'experimental.n71fw')
        self.assertFalse((self.root/'experimental.n71fw').exists())
