#!/usr/bin/env bash
# Re-vendor the ctlog chart (ctlog/charts/) and re-delete the bootstrap pieces.
# Usage: tools/vendor-ctlog-chart.sh <version>   (e.g. 0.3.0)
set -euo pipefail
version=${1:?chart version}
cd "$(git rev-parse --show-toplevel)"
rm -rf ctlog/charts/ctlog
helm pull ctlog --repo https://sigstore.github.io/helm-charts --version "$version" --untar --untardir ctlog/charts
t=ctlog/charts/ctlog/templates
# The two one-shot Jobs, their service accounts, and the Roles/RoleBindings that
# exist only for those accounts: Fleet cannot reconcile a one-shot Job, and the
# bindings would point at accounts that no longer exist.
rm -f "$t/createtree-job.yaml" "$t/createtree-serviceaccount.yaml" \
      "$t/createctconfig-job.yaml" "$t/createctconfig-serviceaccount.yaml" \
      "$t/cm-operator-role.yaml" "$t/cm-operator-rolebinding.yaml" \
      "$t/secret-operator-role.yaml" "$t/secret-operator-rolebinding.yaml"
printf 'Vendored from sigstore/helm-charts ctlog %s.\nRemoved on purpose: the createtree/createctconfig Jobs, their service accounts and their operator Roles/RoleBindings. They ran once on 2026-12-06; a from-scratch rebuild re-adds them by installing the chart unmodified.\n' "$version" > ctlog/charts/.vendored
