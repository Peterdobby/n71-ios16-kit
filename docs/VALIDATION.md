# Validation

Updated: 2026-12-07.


## Official-input reconstruction

A clean checkout completed a full build using only the four pinned official
IPSWs, verified official image caches and dependencies fetched by `setup`. The
builder did not consume the historical prepared payload or device files.

- All four IPSWs passed size, SHA-1, SHA-256 and BuildManifest identity checks.
- The reconstructed raw kernel and device tree match the baseline's pinned
  digests; both passed IM4P decoding round trips.
- 453 official-file copies and eight file patches resolved without missing
  sources. Original UID/GID values were captured for 275,522 selected entries
  before remounting the official images without ownership enforcement. This
  permits non-root reads while preserving installed file ownership.
- All 42 dyld cache files and 192,462 signed pages passed verification.
- The system archive contains 276,035 entries. The three validated layers contain
  276,065 entries and 10,123,146,538 uncompressed bytes.
- The detached launchd signature is valid and its hashes are included in the
  5,384-entry effective trust cache along with the rebuilt runtime utilities.
- Comparison against the historical system catalog found seven intended launch
  job log-redirection removals, the regenerated launchd cache/signature, removal
  of legacy diagnostic jobs and personal access files, and the new generic job.
  Other common system file bytes, owners and permissions match the baseline.
- The resulting local bundle is 5,328,363,520 bytes and contains 14 payload files.
- A fresh import verified all 14 files and passed the full payload/layer check.
- Native 19H422 diagnostic assets rebuilt successfully. A six-component target
  boot bundle passed packaging/readback checks using a synthetic session and
  the public diagnostic ticket, without USB transmission. WLAN boot options
  and root-device namespace translation were preserved.
- 76 host tests passed without skips in the clean checkout, including original
  ownership preservation and private-key readback log redaction.

Machine-readable results are in [official-build-validation.json](official-build-validation.json).

The new candidate uses a generic runtime and per-install SSH credentials. It has
not yet received a fresh physical installation or device boot test. Historical
Hello/Wi-Fi observations below apply to the previous prepared baseline. They are
not proof that the newly reconstructed candidate has booted. Activation and
cellular service remain unresolved. The optional Finder-style IPSW assembly and
restore path is still unverified.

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
