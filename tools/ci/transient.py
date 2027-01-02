"""Retry a CI command that failed for a transient upstream reason.

fleet-validate pulls ~200 Helm charts from their upstreams per run, mostly GitHub
release assets. One flaky asset used to fail the whole run: from 2026-11-30 21:00Z
GitHub's release edge answered `618 jwt:expired` for a random few charts each run
and 18 of 19 runs failed. The curl downloads in .gitlab-ci.yml already retried;
`helm pull`/`helm template` (render-bundles.py) and `fleet apply` (bundle-gate.py)
did not.

Only a failure that names a transient download cause is retried. A wrong version,
a missing chart or a template error fails on the first attempt: retrying a real
error only hides it for longer.
"""
from __future__ import annotations

import re
import subprocess
import time
from typing import Callable

# Upstream edge or transport failures. Anchored on the HTTP status the tools print
# (`: 618 jwt:expired`, `unexpected status 618`, `: 504 Gateway Timeout`) and on
# connection-level errors. 4xx other than 429 are real errors and stay out.
_TRANSIENT = re.compile(
    r"(?:[:\s]|status\s)(?:5\d\d|6\d\d|429)\b"
    r"|jwt:expired"
    r"|connection reset by peer|connection refused|i/o timeout"
    r"|TLS handshake timeout|unexpected EOF|EOF$",
    re.IGNORECASE | re.MULTILINE,
)

ATTEMPTS = 5
BASE_DELAY = 5.0


def is_transient(stderr: str) -> bool:
    return bool(stderr) and bool(_TRANSIENT.search(stderr))


def retry(run: Callable[[], subprocess.CompletedProcess],
          attempts: int = ATTEMPTS,
          sleep: Callable[[float], None] = time.sleep) -> subprocess.CompletedProcess:
    """Call `run` until it succeeds, it fails for a non-transient reason, or the
    attempts run out; return the last result. Backoff doubles: 5, 10, 20, 40 s."""
    res = run()
    for n in range(1, attempts):
        if res.returncode == 0 or not is_transient(res.stderr):
            return res
        sleep(BASE_DELAY * 2 ** (n - 1))
        res = run()
    return res
