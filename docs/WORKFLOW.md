# Build, install and tethered boot

## Preparation

`./n71.sh setup` fetches pinned tool blobs, the upstream SSH overlay and the
public CPID 0x8000 diagnostic ticket. Downloads are checked against recorded
SHA-256 values. No device-specific restore ticket is published or downloaded.

`./n71.sh fetch-official` downloads and verifies all four official IPSWs.
`./n71.sh build-official` reconstructs `work/candidate` using the published patch
recipes. It never reads a historical prepared payload or device directory.
Allow 80 GB for the complete workflow. A custom layout is supported:

```sh
./n71.sh fetch-official --firmware-dir /path/to/firmware
./n71.sh build-official --firmware-dir /path/to/firmware \
  --output work/candidate --work /path/to/scratch
./n71.sh build --native /path/to/firmware/iPhone_4.7_15.8.8_19H422_Restore.ipsw
```

The output and scratch directories must be separate. Output must not already
exist. Scratch official DMGs can be reused, but are compared against the original
IPSW bytes before mounting read-only. Failure leaves evidence for inspection;
choose a new output after fixing the cause. The builder detaches its own mounts.

`./n71.sh build-firmware --output output/n71-official.n71fw` optionally packages
the result. On a separate checkout, `import-firmware --firmware /path/to/bundle`
imports it into `work/candidate`; import refuses an existing destination.
`fetch` downloads only native 15.8.8 and remains useful for this bundle-only path.
Pass `--native /path/to/19H422.ipsw` to use a custom native input location.

`./n71.sh build` creates a native diagnostic RAM disk and the required component
exports. It does not communicate with a phone. `check` validates the system
archive layers and available boot assets.

## Installation

Connect only the target N71AP and enter DFU. The installer checks board, chip,
board ID and ECID, boots the native diagnostic RAM disk, and verifies the
diagnostic kernel and live ECID before any NAND write.

It identifies the native system and Preboot by APFS metadata, creates one new
system volume, extracts the verified layers, and saves original Preboot files.
Personalized replacements are staged and read back before they are committed.
It never chooses a hard-coded system volume number for the write target.

For official-input candidates, unique SSH client/host keys are generated during
installation and their device copies are read back without logging private key
contents. Keep the private session directory. The bundle itself has no keys.

```sh
./n71.sh install --ecid 0xYOUR_ECID --session-name main --install-ack
```

If the same recorded diagnostic RAM disk is already running after an interrupted
pre-install step, use the matching ECID/session with `--resume-sshrd`. The live
ECID and kernel are checked again. An incomplete installation is not silently
restarted or overwritten.

## Boot and logs

Enter DFU again and run:

```sh
./n71.sh boot --ecid 0xYOUR_ECID --session-name main --serial
```

The installed root volume is translated to the target kernel's disk namespace.
Both legacy WLAN options are included, and the boot clock parameter is refreshed.
The full chain sends six components; it does not use an iBEC local-boot shortcut.

DCSD capture starts before the first upload. `--serial-tail-seconds 45` keeps
capturing after normal OS services appear. The UART runs at 115200 baud.

Session state, transfer logs, backups and runtime observations are stored under
`device/sessions/<ECID>/<session>/`. Exit 3 means OS service confirmation timed
out; exit 4 means a kernel panic was found in the serial log. Successful service
identity confirmation still requires the user to verify Hello or the home
screen. Processes running in the background do not prove display success.

```sh
./n71.sh status --ecid 0xYOUR_ECID --session-name main
./n71.sh prepare-boot --ecid 0xYOUR_ECID --serial
```

`prepare-boot` creates and verifies a full boot bundle without sending it.

## Rollback scope

```sh
./n71.sh rollback --ecid 0xYOUR_ECID --session-name main --install-ack
```

Rollback boots diagnostics and restores this session's verified Preboot originals.
It refuses files changed outside the recorded session. It does not remove the
experimental system volume, restore migrated Data, or revert a radio experiment
performed with other tooling. Preserve the session directory and device backup.
