#!/usr/bin/env python3
"""Run every alert-rule unit test in tests/rules/*.test.yml with vmalert-tool.

A test names the monitoring-rules PrometheusRule (or VMRule) files it exercises in `rule_files`,
exactly as they sit in this repo. vmalert-tool reads plain vmalert rule files, so each
PrometheusRule's `spec.groups` is extracted to a scratch copy and the test is pointed at
it; the rule under test is therefore byte-for-byte the expression the cluster loads.

⚠️ vmalert-tool's clock starts at 2000-01-01T00:00:00Z (time() = 946684800 + eval_time):
an input series that carries a TIMESTAMP as its value (kube_pod_created, *_last_run…)
must be written on that origin.

usage: VMALERT_TOOL=.bin/vmalert-tool [RULE_TEST_JOBS=n] python3 tools/ci/rule-tests.py [--changed-since BASE] [TEST ...]
(files run concurrently, os.cpu_count() at a time by default). With no TEST every
tests/rules/*.test.yml runs. `--changed-since BASE` runs only the tests the diff
BASE..HEAD can affect: a test whose `rule_files` the range touches, a changed test
file, or every test when the harness itself changed (CI does this on MR pipelines;
main keeps the full run). A range that cannot be diffed also runs everything: "I
could not tell what changed" must never read as "nothing to do". Naming files runs
only those, for test-first work on one rule (infra-dpcnn). A TEST path is taken from
the cwd, else from the repo root.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import yaml

ROOT = Path(__file__).absolute().parent.parent.parent

# A change here can change what every test means, so it runs every test.
HARNESS_PREFIX = "tools/ci/"
HARNESS_FILES = (".gitlab-ci.yml",)   # the pinned VMUTILS_VERSION lives here


# Both CRDs carry vmalert's rule-file shape in spec.groups (monitoring-rules/38-* is a VMRule).
RULE_KINDS = ("PrometheusRule", "VMRule")


def vmalert_rule_file(doc: dict) -> dict:
    if doc.get("kind") not in RULE_KINDS:
        raise ValueError(f"not a PrometheusRule/VMRule: kind={doc.get('kind')!r}")
    return {"groups": doc["spec"]["groups"]}


def prometheus_rule(text: str) -> dict:
    """The one PrometheusRule (or VMRule) in a rule file; other documents (a ServiceMonitor) are skipped."""
    rules = [d for d in yaml.safe_load_all(text) if d and d.get("kind") in RULE_KINDS]
    if len(rules) != 1:
        raise ValueError(f"expected exactly one PrometheusRule, found {len(rules)}")
    return rules[0]


def prepare(test: dict, root: Path, out: Path) -> dict:
    """Return a copy of `test` whose rule_files point at extracted vmalert rule files in `out`.

    `exclude_groups` (file-level) drops the named rule groups from the extracted copy. It
    models the one evaluation in which a recording rule's result is not yet in the store:
    vmalert reads a group's recorded series only after it has been written back, so after a
    backend restart the alerting groups run once without it. Every named group must exist,
    so a typo fails the test instead of silently excluding nothing.
    """
    out.mkdir(parents=True, exist_ok=True)
    drop = set(test.get("exclude_groups") or [])
    files = []
    for i, rel in enumerate(test.get("rule_files") or []):
        doc = prometheus_rule((root / rel).read_text())
        groups = vmalert_rule_file(doc)["groups"]
        present = {g.get("name") for g in groups}
        missing = drop - present
        if missing:
            raise ValueError(f"{rel}: exclude_groups names no such group: {sorted(missing)}")
        dest = out / f"{i}-{Path(rel).name}"
        dest.write_text(yaml.safe_dump({"groups": [g for g in groups if g.get("name") not in drop]}))
        files.append(str(dest))
    prepared = {**test, "rule_files": files}
    prepared.pop("exclude_groups", None)
    return prepared


def run_one(test: Path, root: Path, tool: str, scratch: Path) -> tuple[str, int, str]:
    """Run one test file; return (name, exit code, its log block)."""
    work = scratch / test.stem
    prepared = prepare(yaml.safe_load(test.read_text()), root, work)
    runnable = work / test.name
    runnable.write_text(yaml.safe_dump(prepared))
    proc = subprocess.run([tool, "unittest", "--files", str(runnable)],
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    return test.name, proc.returncode, f"== {os.path.relpath(test, root)}\n{proc.stdout}"


def selected(root: Path, names) -> list[Path]:
    """The named test files (from the cwd, else the repo root), or every one when none is named.

    A name that resolves to nothing raises: a typo must never read as '0/0 passed'."""
    if not names:
        tests = sorted((root / "tests" / "rules").glob("*.test.yml"))
        if not tests:
            raise FileNotFoundError("no tests/rules/*.test.yml")
        return tests
    found = [next((p for p in (Path(n), root / n) if p.is_file()), None) for n in names]
    missing = [n for n, p in zip(names, found) if p is None]
    if missing:
        raise FileNotFoundError(f"no such rule test file: {', '.join(missing)}")
    return [p.absolute() for p in found]


def run_all(root: Path, tool: str, jobs: int, names=()) -> tuple[list[str], str, int]:
    """Run the selected test files concurrently; return (failed, log in file order, total).

    The files are independent: vmalert-tool binds a random free port and keeps its storage
    in memory. Run one after another they cost ~14 s each, 819 s of fleet-validate in all."""
    tests = selected(root, names)
    with tempfile.TemporaryDirectory() as d, ThreadPoolExecutor(max_workers=jobs) as pool:
        results = list(pool.map(lambda t: run_one(t, root, tool, Path(d)), tests))
    failed = [name for name, rc, _ in results if rc != 0]
    return failed, "".join(log for _, _, log in results), len(results)


def summary(failed: list[str], total: int) -> str:
    line = f"{total - len(failed)}/{total} rule test files passed"
    return line + (f"; FAILED: {', '.join(failed)}" if failed else "")


def worker_count(setting: str | None, cpus: int | None) -> int:
    """RULE_TEST_JOBS when set, else the visible CPUs, else one. A setting of 0 is refused
    by the thread pool rather than silently rounded up."""
    return int(setting or cpus or 1)


def tests_for_change(changed, root: Path) -> tuple[list[Path], str]:
    """The test files a change can make stale, plus the reason, from the changed paths.

    A test names its rule files in `rule_files`, so its verdict is stale when one of
    those files, the test itself, or the harness that runs it changed. An empty
    tests/rules/ raises: a discovery bug must not read as "0/0 passed". An empty
    result is a legitimate pass ONLY because the diff was computed, and the caller
    prints the reason for it.
    """
    tests = sorted((root / "tests" / "rules").glob("*.test.yml"))
    if not tests:
        raise FileNotFoundError("no tests/rules/*.test.yml")
    changed = set(changed)
    harness = sorted(p for p in changed if p.startswith(HARNESS_PREFIX) or p in HARNESS_FILES)
    if harness:
        named = ", ".join(harness[:3]) + (", ..." if len(harness) > 3 else "")
        return tests, f"the rule-test harness changed ({named}), so every test runs"
    picked = []
    for test in tests:
        rel = test.relative_to(root).as_posix()
        rule_files = set(yaml.safe_load(test.read_text(encoding="utf-8")).get("rule_files") or [])
        if rel in changed or changed & rule_files:
            picked.append(test)
    if not picked:
        return [], f"no rule file changed among {len(changed)} path(s)"
    return picked, f"{len(picked)} test file(s) reference a changed rule file or are changed themselves"


def diff_paths(base: str, root: Path) -> list[str] | None:
    """Every path BASE..HEAD touches, or None when that range cannot be diffed.

    None means "unknown", never "nothing": a shallow clone may not hold the base, and a
    force-push can name a commit that is gone. The caller runs every test then.
    """
    try:
        out = subprocess.run(["git", "diff", "--name-only", base, "HEAD"], cwd=root,
                             capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return [line for line in out.stdout.splitlines() if line]


def scope_names(base: str | None) -> list[str] | None:
    """Test paths (absolute) for a change since `base`, [] when nothing applies.

    None means "run everything": no base was given, or the range could not be read.
    """
    if not base:
        return None
    changed = diff_paths(base, ROOT)
    if changed is None:
        print(f"rule-tests: cannot diff {base[:12]}..HEAD; running every test")
        return None
    tests, reason = tests_for_change(changed, ROOT)
    print(f"rule-tests: scoped since {base[:12]}: {reason}")
    return [str(t) for t in tests]


def main(argv=()) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--changed-since", metavar="BASE",
                    help="run only the tests a change since BASE can affect (CI: MR pipelines)")
    ap.add_argument("tests", nargs="*",
                    help="test files to run instead of every tests/rules/*.test.yml")
    args = ap.parse_args(argv)
    tool = os.environ.get("VMALERT_TOOL", "vmalert-tool")
    jobs = worker_count(os.environ.get("RULE_TEST_JOBS"), os.cpu_count())
    try:
        names = scope_names(args.changed_since) if args.changed_since else None
        if names == []:
            print("rule-tests: 0 rule test files to run; nothing this change can break")
            return 0
        failed, log, total = run_all(ROOT, tool, jobs, names if names is not None else args.tests)
    except FileNotFoundError as e:
        print(e, file=sys.stderr)
        return 1
    print(log + summary(failed, total))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
