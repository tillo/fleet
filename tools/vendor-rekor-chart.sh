#!/usr/bin/env bash
# Re-vendor the rekor chart (rekor/charts/) and re-delete the bootstrap Jobs.
# Usage: tools/vendor-rekor-chart.sh <version>   (e.g. 1.9.0)
set -euo pipefail
version=${1:?chart version}
cd "$(git rev-parse --show-toplevel)"
rm -rf rekor/charts/rekor
helm pull rekor --repo https://sigstore.github.io/helm-charts --version "$version" --untar --untardir rekor/charts
# One-shot Jobs: Fleet cannot reconcile a Job that K8s prunes or that already exists.
# The cm-operator Role/RoleBinding exist only for the createtree Job's service
# account; without the Job the binding points at a missing account.
rm -f rekor/charts/rekor/templates/server/createtree-job.yaml \
      rekor/charts/rekor/templates/server/createtree-serviceaccount.yaml \
      rekor/charts/rekor/templates/server/cm-operator-role.yaml \
      rekor/charts/rekor/templates/server/cm-operator-rolebinding.yaml
rm -rf rekor/charts/rekor/charts/trillian/templates/createdb
# Strip the upstream artifacthub.io/images annotation: image-platforms
# resolves every image the tree advertises, and it names backfill-redis
# and friends, which this estate never deploys.
python3 tools/ci/strip-artifacthub-images.py rekor/charts/rekor/Chart.yaml

printf 'Vendored from sigstore/helm-charts rekor %s.\nThe bootstrap Jobs (createtree, createdb) are removed on purpose: Fleet cannot reconcile a one-shot Job.\n' "$version" > rekor/charts/.vendored
