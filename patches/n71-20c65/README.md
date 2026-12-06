# N71AP / 20C65 reconstruction recipes

These recipes reconstruct the historical N71 display/Wi-Fi baseline from the
exact official IPSWs pinned in `sources/official-firmware.json`. They are binary
patches, not a compiler or a general porting algorithm.

- `kernel.json`: BSDIFF40 against the concatenated decoded iPad 16.2 and N71
  15.6 kernels. The exact source lengths/digests and final raw kernel digest are
  checked before any IM4P is emitted.
- `devicetree.json`: BSDIFF40 against the decoded native and donor device trees.
- `root-overrides.json`: explicit source paths, sizes, modes and SHA-256 values
  for official-file copies and the eight patched files under `files/`.

BSDIFF40 data is base85-encoded inside JSON. The decoder uses Python's standard
library; no authoring tools or historical prepared payload are required at build
time. `BYTE_HUNKS` recipes additionally check each replaced byte range. A mismatch
in any pinned source or expected output stops the build.

The final launchd cache is deliberately regenerated after applying the baseline
patch: historical diagnostic services/log paths are removed and the generic kit
runtime job is added. Its new detached signature and the signed runtime utilities
are incorporated into the effective boot trust cache. Device keys are generated
later during installation and are never part of these recipes.

The recipes do not include the later experimental radio packages. Their presence
does not establish a successful boot of the new generic candidate; refer to
`docs/VALIDATION.md` for measured scope and remaining device checks.
