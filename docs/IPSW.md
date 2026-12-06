# Optional custom IPSW assembly

The normal device-tested route uses the native diagnostic RAM disk and installs
the `.n71fw` payload through APFS. The optional IPSW assembler is a separate,
host-only archive construction path. A successfully packed IPSW is not a verified
Finder or idevicerestore restore.

Required local inputs:

1. The validated stable N71 payload.
2. Native iPhone8,1 iOS 15.8.8 / 19H422 IPSW.
3. iPad 5 iOS 16.2 / 20C65 IPSW for the restore RAM disk, or an already patched
   RAM-disk/trust-cache pair.
4. The APFS restore template with SHA-256
   `88b9bed78bf9adf559dcc790d5c8b9dab92cbec0e7c20ebae5c56e01ceb809d4`.
5. Explicit restore tools (`apfs-tool`, `ldid`, `bbupdaterpatch`,
   `restored_external64_patcher`, `trustcache`, and `iBootpatch2`) in addition to
   the standard Kit tools. This advanced tool set is not installed by `setup`.
6. A decrypted native 19H422 iBoot, its appropriate public firmware key file,
   or an already SSV-patched native iBoot IM4P.

```sh
python3 scripts/build_n71_ipsw.py check --candidate work/candidate
python3 scripts/build_n71_ipsw.py export-components \
  --candidate work/candidate --output output/components

python3 scripts/build_n71_ipsw.py build \
  --candidate work/candidate \
  --native firmware/iPhone_4.7_15.8.8_19H422_Restore.ipsw \
  --ipad /absolute/path/to/iPad5_16.2_20C65.ipsw \
  --template /absolute/path/to/restore-template.dmg \
  --tools /absolute/path/to/restore-tools \
  --iboot-raw /absolute/path/to/native-19H422-iboot.raw \
  --output output/custom-ipsw
```

The assembler populates an APFS image with original ownership, verifies dyld
pages and the repaired launchd signature, converts the image, and repacks the
native restore skeleton with the prepared components. macOS administrator
access is used only for this host disk image. It does not access a phone.

This exported 19H422 IPSW path has host contract tests; a complete 19H422 IPSW
image build and device restore have not been repeated for this public milestone.
