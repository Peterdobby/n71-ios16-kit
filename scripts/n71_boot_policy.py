"""N71 20C65 policy carried forward from the previously working hardware chain."""
import re
import time

WIFI_OPTIONS = ('wlan.dk=0', 'wlan.pcie.useOLYHALDriver=0')
BASE_OPTIONS = ('-v', 'debug=0x2014e', 'wdt=-1', 'amfi=0xff', 'cs_enforcement_disable=1')


def nand_bootargs(install_device, *, serial=False, epoch=None):
    match=re.fullmatch(r'disk(?:1s|0s1s)([1-9][0-9]*)',install_device)
    if not match:raise ValueError('invalid N71 installed root device')
    options=['rd=disk1s'+match.group(1),*BASE_OPTIONS,*WIFI_OPTIONS]
    # Existing signed network-probe reads this boot argument to initialize the
    # wall clock; it is regenerated for each boot, never frozen in a release.
    stamp=int(time.time()) if epoch is None else int(epoch)
    if not 1700000000 <= stamp < 4102444800:raise ValueError('host epoch outside supported range')
    options.append('surreal_epoch='+str(stamp))
    if serial:options.append('serial=3')
    return ' '.join(options)


def validate_nand_policy(arguments):
    values=arguments.split()
    for key in ('rd','wlan.dk','wlan.pcie.useOLYHALDriver','surreal_epoch'):
        if len([v for v in values if v.startswith(key+'=')])!=1:raise ValueError('missing/duplicate boot policy: '+key)
    if not all(option in values for option in WIFI_OPTIONS):raise ValueError('N71 requires its historical legacy WLAN selection')
    return True
