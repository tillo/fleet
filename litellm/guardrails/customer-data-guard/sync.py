#!/usr/bin/env python3
"""sync.py — keep the DB-stored litellm guardrail `customer-data-guard` and this
directory in step, without the credential ever entering git.

    python3 sync.py diff             # exit 1 if the live code differs from guard.py
    python3 sync.py deploy           # pre-flight guard.py, then PATCH it into every replica
    python3 sync.py deploy --force   # PATCH every replica even when nothing changed

The guardrail authenticates to Akeyless with a credential that exists only in its
DB row (`custom_code`). guard.py is that same code with the four credential
constants set to PLACEHOLDER. `diff` compares guard.py with the live code after
blanking those constants the same way; `deploy` does the reverse: it reads the
four values from the live row and writes them into guard.py, so the credential
stays where it already was.

Every call runs inside a litellm container against 127.0.0.1:4000 using that
container's own LITELLM_MASTER_KEY, so the master key never leaves the pod either.
Each replica is PATCHed directly: a PATCH through the Service re-registers the
guardrail on the one replica that served it, and the other replicas keep running
the old code.
"""
import difflib
import json
import os
import re
import subprocess
import sys

GUARDRAIL_ID = "405df09d-2db5-465b-b617-b34406ca4fd0"   # customer-data-guard
CONSTANTS = ("akeyless_gw", "akeyless_access_id", "akeyless_access_key", "denylist_path")
PLACEHOLDER = "__FROM_LIVE_ROW__"
CONTEXT = os.environ.get("KUBE_CONTEXT", "mdapi-prod-direct")
NAMESPACE = "litellm"
HERE = os.path.dirname(os.path.abspath(__file__))

_POD_RE = re.compile(r"^litellm-[0-9a-f]{8,10}-[a-z0-9]{5}$")   # the proxy, not -pg, not claude-shim


def _constant_re(name):
    return re.compile(r'^%s = "(.*)"$' % re.escape(name), re.M)


def extract_constants(code):
    """The four credential constants from live code. Refuses anything ambiguous."""
    found = {}
    for name in CONSTANTS:
        values = _constant_re(name).findall(code)
        if len(values) != 1:
            raise ValueError(f"{name}: expected exactly one assignment, found {len(values)}")
        found[name] = values[0]
    return found


def sanitize(code):
    """Live code -> the form kept in git (credential constants blanked)."""
    extract_constants(code)
    for name in CONSTANTS:
        code = _constant_re(name).sub(f'{name} = "{PLACEHOLDER}"', code)
    return code


def render(template, constants):
    """git form + live constants -> deployable code. Refuses a template that does
    not carry exactly the four placeholders, or a value that would need escaping."""
    if template.count(PLACEHOLDER) != len(CONSTANTS):
        raise ValueError(f"template must hold {PLACEHOLDER} exactly {len(CONSTANTS)} times, "
                         f"once per credential constant; found {template.count(PLACEHOLDER)}")
    for name in CONSTANTS:
        value = constants[name]
        if any(ch in value for ch in '"\\\n'):
            raise ValueError(f"{name}: value contains a quote, backslash or newline")
        line = f'{name} = "{PLACEHOLDER}"'
        if template.count(line) != 1:
            raise ValueError(f"{name}: placeholder line not found exactly once")
        template = template.replace(line, f'{name} = "{value}"')
    return template


def drift(template, live_code):
    """Unified diff git -> live, over sanitised text only (never shows a credential)."""
    return list(difflib.unified_diff(template.splitlines(), sanitize(live_code).splitlines(),
                                     "guard.py (git)", "custom_code (live, sanitised)", lineterm=""))


def proxy_pods(names):
    return [n for n in names if _POD_RE.match(n)]


# Runs inside the litellm container: one HTTP call to the local proxy, request on stdin.
IN_POD = r"""
import json, os, sys, urllib.request, urllib.error
req = json.load(sys.stdin)
data = json.dumps(req["body"]).encode() if req.get("body") is not None else None
r = urllib.request.Request("http://127.0.0.1:4000" + req["path"], data=data, method=req["method"],
    headers={"Authorization": "Bearer " + os.environ["LITELLM_MASTER_KEY"],
             "Content-Type": "application/json"})
try:
    with urllib.request.urlopen(r, timeout=60) as resp:
        sys.stdout.write(resp.read().decode())
except urllib.error.HTTPError as e:
    sys.stderr.write("HTTP %d" % e.code)
    sys.exit(1)
"""


def _kubectl(args, stdin=None):
    cmd = ["kubectl", "--context", CONTEXT, "-n", NAMESPACE, *args]
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout, p.stderr


def _call(kubectl, pod, method, path, body=None):
    rc, out, err = kubectl(["exec", pod, "-i", "-c", "litellm", "--", "python3", "-c", IN_POD],
                           stdin=json.dumps({"method": method, "path": path, "body": body}))
    if rc != 0:
        raise RuntimeError(f"{pod}: {method} {path} failed: {err.strip()[:200]}")
    return json.loads(out)


def _pods(kubectl):
    rc, out, err = kubectl(["get", "pods", "-o",
                            "jsonpath={range .items[*]}{.metadata.name}{\"\\n\"}{end}"])
    if rc != 0:
        raise RuntimeError(f"listing pods failed: {err.strip()[:200]}")
    pods = proxy_pods(out.split())
    if not pods:
        raise RuntimeError("no litellm proxy pods found")
    return pods


def _deploy(kubectl, template, row, pods, force, out):
    live = row["litellm_params"]["custom_code"]
    new = render(template, extract_constants(live))
    if new == live and not force:
        out("deploy: live code already matches guard.py; nothing to do (use --force to re-register)")
        return 0
    check = _call(kubectl, pods[0], "POST", "/guardrails/test_custom_code",
                  {"custom_code": new, "test_input": {"texts": ["hello"]}, "input_type": "request"})
    if not check.get("success"):
        out(f"deploy: pre-flight FAILED ({str(check.get('error_type') or 'error')[:80]}); nothing patched")
        return 1
    params = dict(row["litellm_params"], custom_code=new)
    for pod in pods:
        stored = _call(kubectl, pod, "PATCH", f"/guardrails/{GUARDRAIL_ID}", {"litellm_params": params})
        if (stored.get("litellm_params") or {}).get("custom_code") != new:
            out(f"deploy: {pod} did not store the new code; stopping")
            return 1
        out(f"deploy: {pod} re-registered")
    out(f"deploy: done on {len(pods)} replica(s)")
    return 0


def main(argv, kubectl=_kubectl, template=None, out=print):
    if template is None:
        with open(os.path.join(HERE, "guard.py")) as f:
            template = f.read()
    cmd, flags = (argv[0], argv[1:]) if argv else ("", [])
    if (cmd, flags) not in (("diff", []), ("deploy", []), ("deploy", ["--force"])):
        out(__doc__.strip().splitlines()[3])
        return 2
    pods = _pods(kubectl)
    row = _call(kubectl, pods[0], "GET", f"/guardrails/{GUARDRAIL_ID}")
    if cmd == "diff":
        lines = drift(template, row["litellm_params"]["custom_code"])
        out("\n".join(lines) if lines else "diff: live code matches guard.py")
        return 1 if lines else 0
    return _deploy(kubectl, template, row, pods, flags == ["--force"], out)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
