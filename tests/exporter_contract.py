"""Shared contract for the in-namespace export CronJobs (export steering rule 1, infra-ydify).

Each exporter is a CronJob with two steps:
  fetch  (initContainer) produces an archive in $WORK, checks it, and writes
         $WORK/status (ok|failed), $WORK/file (path) and $WORK/key (object key);
  upload (rclone) copies a good archive to the namespace's own OBC bucket, deletes objects
         older than EXPORT_RETAIN, and ALWAYS pushes <EXPORT_METRIC>_last_run_success 0|1.
The upload script is the SAME text in every exporter (asserted below), parameterised only by
env: one behaviour, one place to change it, even though a ConfigMap cannot cross namespaces.

A test module declares its EXPORTER and inherits ExporterContract.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import pathlib
import subprocess
import tempfile

import fleetlib


@dataclasses.dataclass(frozen=True)
class Exporter:
    dir: str            # fleet path holding cronjob.yml, obc.yml, netpol.yml, pushgw-writer-es.yml
    namespace: str
    job: str            # Pushgateway job label
    metric: str         # metric prefix: <metric>_last_run_success
    bucket: str
    fetch_port: int     # the one workload port the fetch step talks to
    bucket_readers: tuple = ("offsite",)   # RGW users granted Get/List on the bucket


ALL: list[Exporter] = []


def register(e: Exporter) -> Exporter:
    ALL.append(e)
    return e


def docs(e, name):
    return [d for d in fleetlib.load_docs(e.dir + name) if d]


def one(e, name, kind):
    return next(d for d in docs(e, name) if d["kind"] == kind)


def cronjob(e):
    return one(e, "cronjob.yml", "CronJob")


def pod_spec(e):
    return cronjob(e)["spec"]["jobTemplate"]["spec"]["template"]["spec"]


def container(e, name):
    spec = pod_spec(e)
    return next(c for c in spec.get("initContainers", []) + spec["containers"] if c["name"] == name)


def env(e, name):
    return {x["name"]: x.get("value") for x in container(e, name).get("env", [])}


def run_container(e, name, stubs, work, extra_env=None):
    """Run a container's script in a sandbox: stub binaries first on PATH, WORK/TMPDIR
    pointing at temp dirs, the container's own literal env values applied.
    Returns (exit code, combined output, tmp dir)."""
    tmp = pathlib.Path(tempfile.mkdtemp())
    bindir = tmp / "bin"
    bindir.mkdir()
    for stub_name, body in stubs.items():
        path = bindir / stub_name
        path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
        path.chmod(0o755)
    own = {k: v for k, v in env(e, name).items() if v is not None and k != "HOME"}
    proc = subprocess.run(
        ["sh", "-c", container(e, name)["args"][0]], capture_output=True, text=True, timeout=60,
        env={**own, "PATH": f"{bindir}:/usr/bin:/bin", "WORK": str(work), "TMPDIR": str(tmp),
             "BUCKET_NAME": e.bucket, "PUSHGW_WRITER_PASSWORD": "pw", **(extra_env or {})})
    return proc.returncode, proc.stdout + proc.stderr, tmp


def workdir():
    return pathlib.Path(tempfile.mkdtemp())


# wget stub: records its argv and the body it would POST
WGET = ('echo "$@" > "$TMPDIR/wget-args"; while [ $# -gt 0 ]; do '
        '[ "$1" = --post-file ] && cat "$2" > "$TMPDIR/pushed"; shift; done')
RCLONE_LOG = 'echo "$@" >> "$TMPDIR/rclone-calls"'


class ExporterContract:
    EXPORTER: Exporter

    # ---- upload: same script everywhere, behaviour proven in a sandbox -----------------
    def staged(self, status):
        w = workdir()
        (w / "status").write_text(status + "\n")
        f = w / "archive.bin"
        f.write_bytes(b"x" * 1234)
        (w / "file").write_text(str(f) + "\n")
        (w / "key").write_text("2026-12-08/archive.bin\n")
        return w

    def test_upload_script_is_the_shared_one(self):
        mine = container(self.EXPORTER, "upload")["args"][0]
        for other in ALL:
            self.assertEqual(mine, container(other, "upload")["args"][0],
                             f"upload script differs from {other.dir}: change all copies together")

    def test_good_archive_is_uploaded_under_its_key_and_reported(self):
        e = self.EXPORTER
        rc, out, tmp = run_container(e, "upload", {"rclone": RCLONE_LOG, "wget": WGET}, self.staged("ok"))
        self.assertEqual(rc, 0, out)
        pushed = (tmp / "pushed").read_text()
        self.assertIn(f"{e.metric}_last_run_success 1", pushed)
        self.assertIn(f"{e.metric}_size_bytes 1234", pushed)
        self.assertIn(f"{e.metric}_last_run_timestamp_seconds ", pushed)
        calls = (tmp / "rclone-calls").read_text()
        self.assertIn(f"rgw:{e.bucket}/2026-12-08/archive.bin", calls)
        self.assertIn(f"delete --min-age {env(e, 'upload')['EXPORT_RETAIN']}", calls)

    def test_failed_fetch_is_not_uploaded_and_reported(self):
        e = self.EXPORTER
        rc, _, tmp = run_container(e, "upload", {"rclone": RCLONE_LOG, "wget": WGET}, self.staged("failed"))
        self.assertNotEqual(rc, 0)
        self.assertIn(f"{e.metric}_last_run_success 0", (tmp / "pushed").read_text())
        self.assertFalse((tmp / "rclone-calls").exists())

    def test_failed_upload_is_reported(self):
        e = self.EXPORTER
        rc, _, tmp = run_container(e, "upload", {"rclone": "exit 5", "wget": WGET}, self.staged("ok"))
        self.assertNotEqual(rc, 0)
        self.assertIn(f"{e.metric}_last_run_success 0", (tmp / "pushed").read_text())

    def test_push_goes_to_the_job_as_the_writer(self):
        e = self.EXPORTER
        _, _, tmp = run_container(e, "upload", {"rclone": "true", "wget": WGET}, self.staged("ok"))
        args = (tmp / "wget-args").read_text()
        self.assertIn("Authorization: Basic " + base64.b64encode(b"pg-writer:pw").decode(), args)
        self.assertIn(f"/metrics/job/{e.job}", args)

    # ---- freshness -----------------------------------------------------------------------
    def test_the_job_declares_its_idle_ceiling(self):
        # a Kubernetes CronJob has no Windmill cadence, so BatchJobStale cannot judge it;
        # PushgatewayGroupStale does, from one line in 12-batch-jobs.yml
        rules = fleetlib.repo_root().joinpath(
            "monitoring-rules/batch-jobs/12-batch-jobs.yml").read_text(encoding="utf-8")
        self.assertIn(f'label_replace(vector(172800), "job", "{self.EXPORTER.job}", "", "")', rules)

    # ---- storage ---------------------------------------------------------------------------
    def test_bucket_is_its_own_with_only_the_declared_readers(self):
        e = self.EXPORTER
        obc = one(e, "obc.yml", "ObjectBucketClaim")
        self.assertEqual(obc["spec"]["bucketName"], e.bucket)
        stmts = json.loads(obc["spec"]["additionalConfig"]["bucketPolicy"])["Statement"]
        readers = sorted(p.rsplit("/", 1)[1] for s in stmts for p in s["Principal"]["AWS"])
        self.assertEqual(readers, sorted(e.bucket_readers))
        for s in stmts:
            self.assertEqual(set(s["Action"]), {"s3:ListBucket", "s3:GetObject"})

    def test_upload_uses_the_obc_credential_over_tls(self):
        e = self.EXPORTER
        c = container(e, "upload")
        refs = [x["secretRef"]["name"] for x in c.get("envFrom", []) if "secretRef" in x]
        self.assertEqual(refs, [e.bucket])
        u = env(e, "upload")
        self.assertTrue(u["RCLONE_CONFIG_RGW_ENDPOINT"].startswith("https://"))
        self.assertEqual(u["RCLONE_CA_CERT"], "/trust/ca-bundle.crt")
        self.assertNotIn("config-backups", json.dumps(pod_spec(e)))

    # ---- network ---------------------------------------------------------------------------
    def test_egress_is_an_allow_list_ending_in_deny(self):
        e = self.EXPORTER
        pol = one(e, "netpol.yml", "NetworkPolicy")
        self.assertEqual(pol["spec"]["types"], ["Egress"])
        self.assertIn(f'"{cronjob(e)["metadata"]["name"]}"', pol["spec"]["selector"])
        rules = pol["spec"]["egress"]
        self.assertEqual(rules[-1], {"action": "Deny"})
        ports = sorted(p for r in rules[:-1] for p in r["destination"].get("ports", []))
        self.assertEqual(ports, sorted([53, 53, 443, 8427, e.fetch_port]))

    def test_job_pods_carry_the_policy_label(self):
        e = self.EXPORTER
        labels = cronjob(e)["spec"]["jobTemplate"]["spec"]["template"]["metadata"]["labels"]
        self.assertEqual(labels["app.kubernetes.io/name"], cronjob(e)["metadata"]["name"])

    # ---- credentials -----------------------------------------------------------------------
    def test_namespace_role_reads_the_pushgateway_writer_password(self):
        roles = fleetlib.load_docs("tests/data/ns-store-roles.yml")[0]
        self.assertIn("/mdapi/monitoring/vmauth/pg-writer-password",
                      roles[f"k8s-ns-{self.EXPORTER.namespace}"]["shared"])

    def test_no_external_secret_takes_the_buckets_secret_name(self):
        # 2026-12-08 first deploy: the OpenObserve credentials ExternalSecret targeted
        # `openobserve-meta-export`, the Secret the OBC of the same name owns, so ESO could
        # never take it and the job sat in CreateContainerConfigError
        for name in sorted(p.name for p in fleetlib.repo_root().joinpath(self.EXPORTER.dir).glob("*-es.yml")):
            with self.subTest(file=name):
                es = one(self.EXPORTER, name, "ExternalSecret")
                self.assertNotEqual(es["spec"]["target"]["name"], self.EXPORTER.bucket)

    def test_secrets_come_from_the_namespace_store(self):
        for name in sorted(p.name for p in fleetlib.repo_root().joinpath(self.EXPORTER.dir).glob("*-es.yml")):
            with self.subTest(file=name):
                es = one(self.EXPORTER, name, "ExternalSecret")
                self.assertEqual(es["spec"]["secretStoreRef"], {"kind": "SecretStore", "name": "akeyless"})
