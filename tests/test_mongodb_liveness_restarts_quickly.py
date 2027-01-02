"""Single-member mongod restarts must recover inside one minute.

stream-mongodb (infra-59kci) and horizon-mongodb-rs are single-member replica
sets with `strategy: Recreate`. Every restart gave the new pod a local
replica-set config naming its Service DNS, and mongod's first self-lookup
resolved that name to the OLD pod's IP: "isSelf could not connect via
connectNoHello" -> NodeNotFound. mongod never rechecks, so it waited for the
liveness probe's 10 x 30 s = 5 min restart. On stream that was a 5-6 min
Stream 503 per mongo restart (3 incidents in 7 d on o2 row infra-59kci:
12-11 06:19Z and 12-16 21:25Z / 21:48Z); on horizon every auto-solving
MongoRsGhost badge (o2 row infra-qpgqd) was the same race.

The probe repairs the pod in <= 60 s (6 x 10 s) instead of 5 min, and tells a
fresh install apart from the race by rs.status()'s error code: an uninitialized
set throws NotYetInitialized (94) and must be left alone so the rs-init Job
gets its time; the NodeNotFound state throws InvalidReplicaSetConfig (93) and
must restart. Both states were reproduced in a throwaway namespace 2026-12-17
(94 -> exit 0, 93 -> exit 1).
"""

import unittest

import yaml

from tests.fleetlib import repo_root

ROOT = repo_root()


def mongo_container(bundle: str, deployment: str) -> dict:
    values = yaml.safe_load((ROOT / bundle / "values.yml").read_text())
    dep = next(o for o in values["extraObjects"]
               if o["kind"] == "Deployment" and o["metadata"]["name"] == deployment)
    return next(c for c in dep["spec"]["template"]["spec"]["containers"] if c["name"] == "mongo")


class MongodbLivenessRestartsQuickly:
    bundle = ""
    deployment = ""
    requires_auth = False

    def setUp(self):
        self.container = mongo_container(self.bundle, self.deployment)
        self.probe = self.container["livenessProbe"]
        self.command = " ".join(self.probe["exec"]["command"])

    def test_liveness_restarts_within_a_minute(self):
        self.assertLessEqual(self.probe["periodSeconds"] * self.probe["failureThreshold"], 60)
        self.assertLessEqual(self.probe["timeoutSeconds"], self.probe["periodSeconds"])

    def test_probe_reads_replica_set_health(self):
        self.assertIn("isWritablePrimary", self.command)
        if self.requires_auth:
            self.assertIn("--authenticationDatabase admin", self.command)
            self.assertIn("$MONGO_INITDB_ROOT_PASSWORD", self.command)
            env = {e["name"] for e in self.container.get("env", [])}
            self.assertIn("MONGO_INITDB_ROOT_PASSWORD", env)
        else:
            self.assertNotIn("--authenticationDatabase", self.command)

    def test_fresh_install_is_left_to_the_rs_init_job(self):
        # Only rs.status()'s NotYetInitialized (94) counts as healthy-not-primary.
        self.assertIn("fresh = e.code === 94", self.command)
        self.assertIn("quit(p || fresh ? 0 : 1)", self.command)


class StreamMongodbLivenessRestartsQuickly(MongodbLivenessRestartsQuickly, unittest.TestCase):
    bundle = "stream"
    deployment = "stream-mongodb"
    requires_auth = True


class HorizonMongodbLivenessRestartsQuickly(MongodbLivenessRestartsQuickly, unittest.TestCase):
    bundle = "horizon"
    deployment = "horizon-mongodb-rs"
    requires_auth = False


if __name__ == "__main__":
    unittest.main()
