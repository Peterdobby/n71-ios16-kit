"""Build the RAM diagnostic overlay with automatic mounts disabled."""
import tarfile
import io
from pathlib import Path
from firmware_audit import ROOT

def make_overlay():
    """Retain upstream SSH service; remove install helpers and automatic mounts."""
    target = ROOT / "work" / "diagnostic-overlay.tar"
    target.parent.mkdir(parents=True, exist_ok=True)
    diagnostics = b'''#!/bin/sh
echo "=== RAM-only diagnostic: no volumes are mounted by this script ==="
/usr/bin/uname -a
/usr/sbin/sysctl kern.bootargs kern.version hw.model hw.machine
/sbin/mount
/bin/ls -l /dev/disk*
/usr/sbin/kextstat
/usr/sbin/ioreg -l -w0 -p IODeviceTree
/usr/sbin/ioreg -l -w0 -p IOService
'''
    additions = {
        "usr/bin/collect-port-diagnostics": diagnostics,
        "usr/bin/mount_filesystems": b'#!/bin/sh\necho "Disabled in RAM-only diagnostics. Volumes remain unmounted."\nexit 1\n',
    }
    with tarfile.open(ROOT / "sources/ssh.tar.gz") as src, tarfile.open(target, "w", format=tarfile.USTAR_FORMAT) as out:
        for item in src.getmembers():
            if item.name in additions or item.name.startswith("usr/trollstore") or item.name == "usr/bin/trollstoreinstaller":
                continue
            if item.name.startswith("/") or ".." in Path(item.name).parts:
                raise ValueError("unsafe overlay member")
            out.addfile(item, src.extractfile(item) if item.isfile() else None)
        for name, data in additions.items():
            item = tarfile.TarInfo(name)
            item.size = len(data)
            item.mode = 0o755
            out.addfile(item, io.BytesIO(data))
    return target
