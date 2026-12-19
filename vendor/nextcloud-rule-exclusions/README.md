# nextcloud-rule-exclusions-before.conf (vendored)

The CRS plugin file the nginx edge ACTUALLY loads, taken byte for byte from the
running controller (bead `infra-qwet.4`):

    pod=$(kubectl --context mdapi-prod-direct -n kube-system get pod \
            -l app.kubernetes.io/name=rke2-ingress-nginx -o name | head -1)
    kubectl exec "$pod" -- cat \
      /etc/nginx/modsec-plugins/nextcloud-rule-exclusions-before.conf

- sha256 `de1c94becd47d825a6a957b3110985e4be5857a608fff9c3a0d4c6a7e237fa27`
- 2536 lines; header says plugin version **1.6.0**
- ⚠️ It matches **no** upstream tag: upstream v1.6.0 is 2d75b89b…, v1.7.0 is
  93dd4a1a…. The Rancher image ships a patched copy (it adds 9508503 and
  9508515 and reorders a few rules). Do not "upgrade" this file to an upstream
  tag without re-running the parity corpus.

The Coraza side loads it through the CRS `plugins/*-before.conf` glob, so it
must be present in the wasm image's CRS plugins directory — `eg-poc/waf-global.conf`
drops the nginx include path for exactly that reason. Pending image change:
mdapi/coraza-wasm must copy this file next to the vendored CRS.
