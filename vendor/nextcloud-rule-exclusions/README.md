# nextcloud-rule-exclusions-before.conf (vendored)

The CRS plugin file the Coraza wasm image (mdapi/coraza-wasm) carries, so the
CI job `waf-edge-coraza-load` loads the same rules as the Envoy edge.

- Upstream coreruleset/nextcloud-rule-exclusions-plugin **v1.8.1** (tag
  `7a61167`), `plugins/nextcloud-rule-exclusions-before.conf` byte for byte
- sha256 `5961ff529dcd59fdd0faa3c34720e3ec735d0f8a74437e9d0fdc9361d8671049`,
  the same file and pin as mdapi/coraza-wasm `vendor/` and
  `tests/test_image_pins.py`. Move both together.

⚠️ It is no longer the file the nginx edge loads. nginx runs a Rancher-patched
v1.6.0 that matches no upstream tag (bead `infra-qwet.4`). That copy appends
`tx.allowed_methods` in the CRS 4.22 space form, which CRS 4.31+ rule 911100
never matches, so each WebDAV/CalDAV verb it allows scored 5 on Coraza
(bead `infra-tm7iq`). v1.8.1 writes the `|METHOD|` form and keeps every rule
id of the patched copy, 9508503 and 9508515 included.

The Coraza side loads it through the CRS `plugins/*-before.conf` glob, so it
must be in the wasm image's CRS plugins directory. `eg-edge/waf-global.conf`
drops the nginx include path for that reason.
