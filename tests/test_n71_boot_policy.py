import sys
from pathlib import Path
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
from n71_boot_policy import nand_bootargs,validate_nand_policy,WIFI_OPTIONS

class BootPolicyTests(unittest.TestCase):
 def test_historical_wifi_driver_and_provider_options_are_restored(self):
  for root in ('disk1s8','disk0s1s8','disk1s123'):
   args=nand_bootargs(root,epoch=1796540000)
   self.assertTrue(validate_nand_policy(args))
   self.assertTrue(all(x in args.split() for x in WIFI_OPTIONS))
   self.assertNotIn('launchd_unsecure_cache=1',args)
 def test_serial_does_not_change_network_policy(self):
  basic=nand_bootargs('disk1s8',epoch=1796540000)
  serial=nand_bootargs('disk1s8',serial=True,epoch=1796540000)
  self.assertEqual(serial,basic+' serial=3')
 def test_epoch_is_refreshed_for_each_build(self):
  with patch('n71_boot_policy.time.time',side_effect=[1796540000,1796540300]):
   a=nand_bootargs('disk1s8');b=nand_bootargs('disk1s8')
  self.assertIn('surreal_epoch=1796540000',a)
  self.assertIn('surreal_epoch=1796540300',b)
 def test_unsafe_volume_or_implausible_epoch_is_rejected(self):
  for root in ('disk1s0','disk1s8; reboot','/dev/disk1s8','disk1s8 serial=3'):
   with self.subTest(root=root),self.assertRaises(ValueError):nand_bootargs(root)
  with self.assertRaises(ValueError):nand_bootargs('disk1s8',epoch=1)
 def test_missing_and_conflicting_wifi_options_fail(self):
  args=nand_bootargs('disk1s8',epoch=1796540000)
  for bad in (args.replace('wlan.dk=0','wlan.dk=1'),args+' wlan.dk=1',args.replace('wlan.pcie.useOLYHALDriver=0','')):
   with self.subTest(bad=bad),self.assertRaises(ValueError):validate_nand_policy(bad)

if __name__=='__main__':unittest.main()
