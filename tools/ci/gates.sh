#!/bin/bash
# gates.sh SRC.py TEST.py [TEST.py ...]
#
# Run the ub-mode gates (crapper, dryer, mutator) on one tool module against the
# tests that exercise it. Run it from the repo root (or a worktree root).
#
# Why: plain `crapper tools/x.py` scored every tools/ module at 0% coverage. This repo
# has no .venv, the seat's system python has neither coverage nor pip, and pytest.ini
# collects only tools/ci (CI runs the suite with unittest, so it never noticed). The
# whole tests/ tree (~1800 tests) is too slow to rerun per mutant, so the gates get the
# named tests only. Coverage is matched by file path, so tests that import the module
# through sys.path (tests/test_edge_host_tool.py) count.
#
# ⚠️ The mutator mutates a worker copy of the repo whose tests/ is a SYMLINK to this one.
# A test that finds tools/ with Path(__file__).resolve() follows that link back here and
# imports the unmutated module, so every mutant "survives". Use .absolute().
#
# The venv lives outside the repo so every worktree shares it:
#   FLEET_GATES_VENV (default ~/.cache/fleet-gates-venv), --system-site-packages for
#   PyYAML and friends, plus coverage and pytest.
#
# Exit: 0 all gates pass, 1 a gate failed, 2 usage.
set -u
[ $# -ge 2 ] || { sed -n 2,4p "$0" >&2; exit 2; }
src=$1; shift
[ -f "$src" ] || { echo "gates: no such source $src" >&2; exit 2; }
for t in "$@"; do [ -f "$t" ] || { echo "gates: no such test $t" >&2; exit 2; }; done

venv=${FLEET_GATES_VENV:-$HOME/.cache/fleet-gates-venv}
if ! "$venv/bin/python" -c 'import coverage, pytest' 2>/dev/null; then
  python3 -m venv --system-site-packages "$venv" && "$venv/bin/python" -m pip install -q coverage pytest || exit 1
fi
py=$venv/bin/python
data=target/coverage/python/.coverage
tests=$(printf '%q ' "$@")
mkdir -p "$(dirname "$data")"

# -c /dev/null: ignore pytest.ini (its python_files would still match, its testpaths would not).
cov="$py -m coverage run --data-file=$data --source=$(dirname "$src") -m pytest -q -p no:cacheprovider -c /dev/null --rootdir=. $tests && $py -m coverage lcov --data-file=$data -o target/coverage/python/lcov.info"
run="$py -m pytest -q -x -p no:cacheprovider -c /dev/null --rootdir=. $tests"

rc=0
echo "== crapper (threshold 10)"
crapper --coverage-command "$cov" --threshold 10 "$src" || rc=1
echo "== dryer (fails at 0.8)"
dry=$(dryer "$src" 2>&1); echo "$dry"
grep -Eq 'score=(0\.[89]|1)' <<<"$dry" && rc=1
echo "== mutator"
mutator "$src" --test-command "$run" || rc=1
git diff --quiet -- "$src" || { echo "gates: mutator left $src modified" >&2; rc=1; }
exit $rc
