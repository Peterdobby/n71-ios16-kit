# N71 iOS 16 Kit

An experimental macOS command-line kit for building a local firmware bundle,
installing an iOS 16.2 system volume, and tether-booting a **Samsung A9 N71AP
iPhone 6s** from native **iOS 15.8.8 (19H422)**.

**Milestone release:** this repository packages the existing N71 hardware port.
It requires a separately prepared, validated N71 Stage18U system payload. It does
**not** yet rebuild the complete hardware port from stock Apple IPSWs alone.
Apple system files, prepared payloads, device tickets and private keys are not
distributed here.

## Current status

| Area | Evidence and limit |
| --- | --- |
| Native diagnostic boot | iOS 15.8.8 USB SSH used on the test N71AP |
| System installation | APFS system volume and personalized Preboot files written and read back |
| Display baseline | Hello/home screen confirmed, including a repeated cold tethered boot |
| Wi-Fi baseline | Legacy driver restored; scanning and Internet connectivity confirmed |
| Baseband and activation | Unresolved; experimental radio candidates excluded from the stable workflow |
| Public export | Host tests and local bundle/build checks; a fresh-device public-export installation has not been repeated |

The latest radio experiment remained at the Apple logo. It is not the baseline
published here. See [validation](docs/VALIDATION.md) for the separation between
past device results and current host checks.

## Requirements

- macOS, Bash, Python 3.10 or later, and at least 30 GB of working space.
- `irecovery`, `iproxy`, `idevice_id`, `ideviceinfo`, `ssh`, and `curl` in `PATH`.
  The USB tools come from [libirecovery](https://github.com/libimobiledevice/libirecovery),
  [libusbmuxd](https://github.com/libimobiledevice/libusbmuxd), and
  [libimobiledevice](https://github.com/libimobiledevice/libimobiledevice).
- A Samsung A9 N71AP iPhone 6s already running native iOS 15.8.8.
  N71mAP, iPhone 6s Plus and iPad mini 4 are not supported by this release.
- Your prepared stable system payload, described in [local inputs](docs/INPUTS.md).
- A USB cable; a DCSD cable is optional for serial capture at 115200 baud.

Installation adds a system volume and replaces its Preboot components. The first
iOS 16 boot may migrate existing Data. Keep a device backup. Preboot rollback
does not undo Data migration.

## Build a local firmware bundle

```sh
git clone https://github.com/Peterdobby/n71-ios16-kit.git
cd n71-ios16-kit
./n71.sh setup
./n71.sh fetch

# This is your existing prepared N71 payload, not an extracted stock IPSW.
./n71.sh build-firmware \
  --candidate /absolute/path/to/stage18u-display-ready \
  --output output/n71-stable.n71fw
```

`.n71fw` is a Kit firmware bundle containing the verified system layers,
components and receipts. It is a tar-based format with a SHA-256 file manifest,
not a Finder restore IPSW. Device-bound payloads retain their ECID binding.

## Import, prepare, install and boot

```sh
./n71.sh import-firmware --firmware output/n71-stable.n71fw
./n71.sh build
./n71.sh check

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
prepared payload, a native 15.8.8 restore skeleton, and explicit local restore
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
