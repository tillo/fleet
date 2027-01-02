#!/usr/bin/env bash
# Behaviour test of the Coraza port: load it the way the WAF does and run the
# parity corpus. Needs the CRS tree and the loadcheck binary:
#   CRS_DIR=... LOADCHECK=... tests/run-waf-parity.sh
# Exit 77 = prerequisites absent (the Python test reports it as a skip).
set -euo pipefail
cd "$(dirname "$0")/.."
CRS_DIR=${CRS_DIR:-}
LOADCHECK=${LOADCHECK:-}
[ -n "$CRS_DIR" ] && [ -d "$CRS_DIR/rules" ] || { echo "no CRS_DIR"; exit 77; }
[ -n "$LOADCHECK" ] && [ -x "$LOADCHECK" ] || { echo "no LOADCHECK"; exit 77; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
{
  echo "SecRuleEngine On"
  echo "SecRequestBodyAccess On"
  echo "SecResponseBodyAccess Off"
  ## Every ported directive BEFORE CRS: the engine-state and ctl rules are
  ## phase 1 and must act before a CRS phase-1 rule can deny.
  ## ...through the same CRS 4.31 allowed_methods rewrite every emitted policy
  ## applies (tools/waf_port.py crs431_methods); the raw port keeps the nginx
  ## list format, which 4.31 reads as "no method allowed" (911100 on every
  ## request, +5 on each case's score).
  tail -n +4 eg-edge/waf-global.conf | python3 -c 'import sys; sys.path.insert(0, "tools"); import waf_port; [print(waf_port.crs431_methods(l.rstrip("\n"))) for l in sys.stdin]'
  echo "Include $CRS_DIR/crs-setup.conf"
  echo "Include $CRS_DIR/plugins/*-config.conf"
  echo "Include $CRS_DIR/plugins/*-before.conf"
  echo "Include $CRS_DIR/rules/*.conf"
  echo "Include $CRS_DIR/plugins/*-after.conf"
} > "$tmp/default.conf"
"$LOADCHECK" "$tmp/default.conf" tests/waf-cases.tsv
