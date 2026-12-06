# Official firmware inputs

`fetch-official` downloads four pinned, unmodified IPSWs from Apple's HTTPS CDN.
`build-official` checks file size, SHA-1, SHA-256, build number and the required
erase identity before extracting any components. Existing local files must pass
the same checks. The full download is approximately 21.8 GB.

| Role | Official IPSW | Purpose |
| --- | --- | --- |
| `native156` | iPhone 6s, 15.6 / 19G71 | A9 hardware components and native firmware |
| `ipad162` | iPad (5th generation), 16.2 / 20C65 | System, cryptexes and target kernel |
| `phone162` | iPhone 8, 16.2 / 20C65 | Phone-specific system resources and trust entries |
| `native1588` | iPhone 6s, 15.8.8 / 19H422 | Diagnostic RAM disk and compatible SEP |

The filenames, Apple URLs and digests are in
[`sources/official-firmware.json`](../sources/official-firmware.json).
`--firmware-dir` selects a directory containing these exact filenames. IPSWs may
be symlinked into that directory; their resolved bytes are still fully verified.
No prepared N71 payload, historical device directory or personal SSH key is a
build input.

## Reconstruction recipes

[`patches/n71-20c65`](../patches/n71-20c65) contains version-specific binary patch
recipes. Each recipe checks the decoded source bytes and final output digest.
The kernel and device tree are reconstructed from official native and donor
components. The system recipe selects official image trees, copies 453 overrides
from verified source files and applies eight file patches.

The builder generates the N71 jetsam policy and launch jobs, removes historical
diagnostic jobs/log redirections, signs the final launchd cache, and includes the
required CodeDirectory hashes in a new trust cache. All 42 dyld cache files and
192,462 signed pages are checked. Generic runtime utilities are extracted from
the pinned SSH archive/native diagnostic image; the clock helper is compiled
from the included C source with Apple Command Line Tools.

This reconstructs the published binary port; it does not compile Apple's iOS
sources or automatically adapt patches to other builds or boards. Radio
experiments are excluded. Building a candidate does not prove a successful
device installation, activation or cellular service.

## Candidate and bundle contract

The generated candidate contains `receipt.json`, `dependencies.json`,
`install-contract.json`, `official-build.json`, four boot components, three system
layers and the launchd signature repair manifest. Existing Stage18U candidates
remain supported by `build-firmware` and `import-firmware` for local compatibility.
All declared file sizes, SHA-256 values, launchd signatures, overlays, trust data
and archive path types are verified.

Official-input bundles contain no SSH credentials and have no historical ECID
binding. Installation generates separate client and host keys, writes only the
required credentials to the selected device, and retains the host-side private
client key under the private session directory. Older local payloads retain any
ECID binding declared by their original contract.

The native 15.8.8 download/decryption metadata used by the diagnostic asset
builder is also recorded in `sources/n71-base-15.8.8.json`. Its public decryption
facts are attributed to the linked Apple Wiki revision.

Keep IPSWs, scratch images, candidates, bundles, keys, tickets and device logs
outside Git. Standard generated paths are ignored and the public source audit
rejects tracked private artifacts.
