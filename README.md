# N71 iOS 16 Kit

An experimental macOS command-line kit for building a local firmware bundle,
installing an iOS 16.2 system volume, and tether-booting a **Samsung A9 N71AP
iPhone 6s** from native **iOS 15.8.8 (19H422)**.

The official-input builder reconstructs the N71 port from four unmodified Apple
IPSWs and the version-pinned patch recipes in this repository. A private prepared
system payload is no longer required. This is binary reconstruction from official
components, not compilation of iOS from source. Firmware downloads and generated
files remain local.

## Current status

| Area | Evidence and limit |
| --- | --- |
| Native diagnostic boot | iOS 15.8.8 USB SSH used on the test N71AP |
| System installation | APFS system volume and personalized Preboot files written and read back |
| Display baseline | Hello/home screen confirmed, including a repeated cold tethered boot |
| Wi-Fi baseline | Legacy driver restored; scanning and Internet connectivity confirmed |
| Baseband and activation | Unresolved; experimental radio candidates excluded from the stable workflow |
| Official-input build | Complete system reconstruction and local bundle validation; see the validation report |
| Fresh installation | The newly reconstructed candidate has not yet been installed and booted on a fresh device |

The latest radio experiment remained at the Apple logo. It is not the baseline
published here. See [validation](docs/VALIDATION.md) for the separation between
past device results and current host checks.

## Requirements

- macOS, Bash, Python 3.10 or later, and Apple Command Line Tools (`clang`, `lipo`,
  `codesign`). Allow 80 GB for downloads, scratch images and bundle/import checks.
- `irecovery`, `iproxy`, `idevice_id`, `ideviceinfo`, `ssh`, and `curl` in `PATH`.
  The USB tools come from [libirecovery](https://github.com/libimobiledevice/libirecovery),
  [libusbmuxd](https://github.com/libimobiledevice/libusbmuxd), and
  [libimobiledevice](https://github.com/libimobiledevice/libimobiledevice).
- A Samsung A9 N71AP iPhone 6s already running native iOS 15.8.8.
  N71mAP, iPhone 6s Plus and iPad mini 4 are not supported by this release.
- Four official IPSWs, downloaded and verified by the kit; see [inputs](docs/INPUTS.md).
- A USB cable; a DCSD cable is optional for serial capture at 115200 baud.

Installation adds a system volume and replaces its Preboot components. The first
iOS 16 boot may migrate existing Data. Keep a device backup. Preboot rollback
does not undo Data migration.

## Build from official firmware

```sh
git clone https://github.com/Peterdobby/n71-ios16-kit.git
cd n71-ios16-kit
./n71.sh setup
./n71.sh fetch-official
./n71.sh build-official
./n71.sh build
./n71.sh check
```

`build-official` writes `work/candidate` and uses `work/candidate-work` for
verified scratch images. It checks all four IPSW digests and identities before
reconstructing the kernel, device tree, system layers, detached launchd signature
and boot trust cache. Existing output directories are refused. See the
[workflow guide](docs/WORKFLOW.md) for custom input and scratch locations.

Optionally save the candidate as a portable local bundle:

```sh
./n71.sh build-firmware --output output/n71-official.n71fw
```

`.n71fw` contains the verified system layers, components and receipts with a
SHA-256 file manifest. On another checkout, run `setup`, `fetch`,
`import-firmware --firmware /path/to/n71-official.n71fw`, then `build` and `check`.
Import requires an absent `work/candidate`. The bundle contains no device SSH
credentials; each installation generates its own keys.

## Install and boot

```sh

# Enter DFU with only the target device connected.
./n71.sh install --ecid 0xYOUR_ECID --install-ack

# After installation, enter DFU again.
./n71.sh boot --ecid 0xYOUR_ECID --serial --serial-tail-seconds 45
```

Omit `--serial` if no DCSD cable is attached; a unique `cu.usbserial-*` port is
detected automatically. Use `--no-serial` to disable automatic capture.

Run `./n71.sh` without arguments for the interactive menu with Y/N confirmation.
See [the workflow guide](docs/WORKFLOW.md) for resume, status and rollback.

Full boot sends **iBSS, iBEC, device tree, native SEP, trust cache and kernel**,
followed by `bootx`. Every upload shows the tool's real progress. The boot command
does not treat transfer completion as OS or display success.

## Optional IPSW archive assembly

`scripts/build_n71_ipsw.py` also assembles an experimental custom IPSW from the
generated candidate, a native 15.8.8 restore skeleton, and explicit local restore
tools/template inputs. See [IPSW assembly](docs/IPSW.md). Building this archive
does not establish that a Finder or idevicerestore restore is supported. The
device-tested installation route is the SSH RAM-disk/APFS workflow above.

## Tests

```sh
PYTHONPATH=scripts python3 -m unittest discover -s tests -v
bash -n n71.sh
```

Tests use fixtures for USB, SSH and NAND operations. They do not flash a device.
The local full-size bundle validation is recorded separately in
[the validation report](docs/VALIDATION.md).

## Credits and license

The project follows the diagnostic/APFS/Preboot approach of
[surrealra1n](https://github.com/pwnerblu/surrealra1n). The later radio investigation
also studied [refract](https://github.com/CelestialSayuki/refract); its N56/A8
patch offsets are not applied to N71/A9. See [NOTICE](NOTICE) for pinned sources.

Original Kit code is distributed under Apache-2.0; third-party tools retain their
respective licenses and are fetched separately. Apple firmware remains subject
to Apple's terms and is not included in this repository.
