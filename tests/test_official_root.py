import gzip
from pathlib import Path
import plistlib
import tarfile
import tempfile
import unittest
from unittest.mock import patch

from official_root import clean_cache,write_system


class OfficialRootTests(unittest.TestCase):
    def test_archive_preserves_original_ownership_with_ownerless_source_mount(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);source=root/'source';source.mkdir()
            restricted=source/'master.passwd';restricted.write_bytes(b'official fixture\n');restricted.chmod(0o600)
            selected={'private/etc/master.passwd':{'image':'donor','path':'master.passwd'}}
            output=root/'rootfs.tar.gz'
            with patch('official_root.plan',return_value=selected):
                catalog=write_system(output,{'donor':source},{},{},root,
                                     {'private/etc/master.passwd':(0,0)})
            with tarfile.open(output) as archive:
                item=archive.getmember('private/etc/master.passwd')
                self.assertEqual((item.uid,item.gid,item.mode),(0,0,0o600))
                self.assertEqual(archive.extractfile(item).read(),b'official fixture\n')
            self.assertEqual(catalog['private/etc/master.passwd']['uid'],0)

    def test_changed_tree_is_rejected_before_archive_creation(self):
        with tempfile.TemporaryDirectory() as temp:
            output=Path(temp)/'out.tar.gz'
            with patch('official_root.plan',return_value={'unexpected':{}}):
                with self.assertRaisesRegex(ValueError,'tree changed'):
                    write_system(output,{},{},{},Path(temp),{})
            self.assertFalse(output.exists())

    def test_runtime_jobs_and_ui_console_redirects_are_removed(self):
        config={'LaunchDaemons':{
            '/old':{'Label':'com.surreal.old'},
            '/cc':{'Label':'com.apple.CommCenter','StandardErrorPath':'/dev/console'},
            '/bb':{'Label':'com.apple.backboardd','StandardOutPath':'/private/var/log/surreal162/bb.log'},
            '/ordinary':{'Label':'com.apple.other','StandardErrorPath':'/var/log/valid.log'}}}
        result=clean_cache(plistlib.dumps(config),{'Label':'org.n71.runtime'})['LaunchDaemons']
        self.assertNotIn('/old',result)
        self.assertNotIn('StandardErrorPath',result['/cc'])
        self.assertNotIn('StandardOutPath',result['/bb'])
        self.assertEqual(result['/ordinary']['StandardErrorPath'],'/var/log/valid.log')
        self.assertEqual(result['/System/Library/LaunchDaemons/org.n71.runtime.plist']['Label'],'org.n71.runtime')
