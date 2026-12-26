#!/usr/bin/env bash
# Render Kyverno's CRDs for one chart version into the four kyverno-crds-*/crds.yaml
# bundles. Run it whenever kyverno/fleet.yaml moves;
# tests/test_kyverno_crds_match_controller.py fails until you do.
#
#   tools/vendor-kyverno-crds.sh 3.10.0
#
# Why rendered and not part of the chart release: see that test's docstring (release
# Secret 96.8% of 1 MiB with the CRDs in it). Every CRD the chart renders must be
# assigned to a bundle below; an unknown one stops the script, because each bundle is
# sized against the release-Secret gate by hand.
set -euo pipefail

version=${1:?usage: $0 <kyverno chart version, e.g. 3.10.0>}
root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

helm pull kyverno --repo https://kyverno.github.io/kyverno/ --version "$version" -d "$work" >/dev/null
helm template kyverno "$work"/kyverno-"$version".tgz -n kyverno > "$work/all.yaml"

python3 - "$work/all.yaml" "$version" "$root" <<'PY'
import re, sys
src, version, root = sys.argv[1:]
# bundle -> CRD names. Sizes (raw-bundle release estimate, 3.10.0): clusterpolicies and
# policies ~52% each; the CEL kinds 3-23% each. Keep every bundle under ~75%.
BUNDLES = {
    "kyverno-crds-clusterpolicies": [
        "clusterpolicies.kyverno.io", "clustercleanuppolicies.kyverno.io",
        "cleanuppolicies.kyverno.io", "globalcontextentries.kyverno.io",
        "policyexceptions.kyverno.io", "updaterequests.kyverno.io"],
    "kyverno-crds-policies": [
        "policies.kyverno.io", "policyexceptions.policies.kyverno.io",
        "ephemeralreports.reports.kyverno.io", "clusterephemeralreports.reports.kyverno.io",
        "policyreports.wgpolicyk8s.io", "clusterpolicyreports.wgpolicyk8s.io"],
    "kyverno-crds-cel": [
        "imagevalidatingpolicies.policies.kyverno.io", "mutatingpolicies.policies.kyverno.io",
        "validatingpolicies.policies.kyverno.io"],
    "kyverno-crds-cel-more": [
        "namespacedimagevalidatingpolicies.policies.kyverno.io",
        "namespacedmutatingpolicies.policies.kyverno.io",
        "namespacedvalidatingpolicies.policies.kyverno.io",
        "generatingpolicies.policies.kyverno.io", "namespacedgeneratingpolicies.policies.kyverno.io",
        "deletingpolicies.policies.kyverno.io", "namespaceddeletingpolicies.policies.kyverno.io"],
}
docs = [d for d in re.split(r"^---$", open(src).read(), flags=re.M)
        if re.search(r"^kind: CustomResourceDefinition$", d, re.M)]
by_name = {re.search(r"^  name: (\S+)$", d, re.M).group(1): d for d in docs}
assigned = [n for names in BUNDLES.values() for n in names]
if sorted(by_name) != sorted(assigned):
    sys.exit("CRD set changed: unassigned %s, missing %s — size them and update BUNDLES"
             % (sorted(set(by_name) - set(assigned)), sorted(set(assigned) - set(by_name))))
head = (f"# rendered from https://kyverno.github.io/kyverno/ kyverno {version}\n"
        "# by tools/vendor-kyverno-crds.sh — do not edit by hand.\n")
for bundle, names in BUNDLES.items():
    out = f"{root}/{bundle}/crds.yaml"
    open(out, "w").write(head + "".join("---" + by_name[n].rstrip("\n") + "\n" for n in names))
    print(f"{out}: {len(names)} CRDs for {version}")
PY
