# Milestone validation

Date: 2026-12-06.

## Previously observed on the physical N71AP

The private development workflow installed the system volume and personalized
Preboot components through native iOS 15.8.8 diagnostics. The display-ready
baseline reached Hello/home screen, including a repeated cold tethered boot.
After restoring `wlan.dk=0 wlan.pcie.useOLYHALDriver=0`, the user confirmed Wi-Fi
scanning and Internet connectivity.

These are results for the prepared baseline on the test device. They do not
establish activation, working cellular service, daily-use stability, or support
for other A9 board variants.

Later experimental radio/service-lookup candidates did not pass display or
baseband validation. The most recent user observation was a persistent Apple
logo, despite some background processes being present. The experiments are
excluded from the stable firmware builder and are not published as successful
fixes.

## Public export host checks

- 64 host tests passed in both the export directory and a clean Git checkout,
  covering firmware archive integrity, device binding,
  archive traversal/link rejection, DFU/board/ECID checks, diagnostic identity,
  Preboot staging, full six-component boot, progress output, and Y/N interaction.
- The actual stable payload was packaged as a 5,309,091,840-byte `.n71fw` file.
  A fresh import verified all 57 files against their SHA-256 manifest and then
  revalidated the candidate, detached signature, overlay and trust data.
- Pinned setup downloads were fetched and verified using the exported source.
- Native 15.8.8 diagnostic assets were rebuilt and verified, including kernel
  packaging round-trip and the sparse delta matching the historical builder.
- The real system layers passed checks for 276,066 archive entries and
  10,123,137,813 uncompressed bytes.
- A full six-component target boot bundle was prepared without USB transmission,
  preserving the WLAN policy and excluding local-boot shortcuts and RAM disks.
- Machine-readable results are in [milestone-validation.json](milestone-validation.json).

USB/SSH/NAND operations in unit tests use fixtures. The full-size local payload
checks use real files and do not touch a device. A new installation using the
public export has not been performed on a fresh device. The optional 19H422
IPSW archive path has not received an end-to-end image-build or restore test.

Private firmware inputs, ECIDs, IMEIs, device tickets, key material and raw logs
remain outside the source repository. The public report contains only scope and
test counts.
