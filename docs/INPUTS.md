# Local input contract

This milestone consumes the existing prepared N71 Stage18U payload. It is a
reproducible packaging/install tool for that payload, rather than a from-stock
N71 kernel transplantation recipe.

The candidate directory must contain:

- `receipt.json`, with schema `surrealra1n.n71.stage18u-userspace/v1`, profile
  `18u`, and the N71AP / iPhone8,1 / 16.2 / 20C65 target identity.
- `dependencies.json` and `install-contract.json`, covered by that receipt.
- The declared `rootfs.tar.gz`, `runtime-overlay.tar.gz` and
  `launchd-signature-overlay.tar.gz` system layers.
- The boot files referenced by `dependencies.json`.
- `launchd-signature-fix.json` and every replacement file it declares.

The validator checks file sizes and SHA-256 values, detached launchd signatures,
the matching trust cache, the overlay contents, and archive path types. Import
preserves the original local candidate byte-for-byte. It rejects experimental
radio payloads when building the stable firmware bundle.

Some historical runtime overlays contain a device-bound diagnostic service. If
the contract declares an ECID binding, installation is restricted to that ECID.
Removing an IMG4 envelope does not remove this userspace binding. Creating a
generic, independently provisioned runtime overlay remains future work.

The required native IPSW is the exact iPhone8,1 15.8.8 / 19H422 file recorded in
`sources/n71-base-15.8.8.json`. `fetch` downloads it from Apple CDN and verifies
its size, SHA-256 and BuildManifest. Firmware decryption facts in this JSON are
public values attributed to the linked Apple Wiki revision, not a device ticket.

Keep prepared payloads, `.n71fw` bundles, IPSWs, keys, tickets, device records and
logs outside Git. The repository's ignore rules cover standard working paths;
public source validation also rejects accidental private artifact tracking.
