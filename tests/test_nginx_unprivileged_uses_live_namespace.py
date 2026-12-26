"""nginx-unprivileged is published under docker.io/nginx/, not docker.io/nginxinc/.

Upstream (nginx/docker-nginx-unprivileged) moved its Docker Hub namespace with
1.31.8 (2026-10-21). The old `nginxinc/nginx-unprivileged` repository still
answers, but its newest build is 1.31.7 from 2026-10-19 and every tag there is
frozen. A pin on the old name therefore looks healthy, gets no Renovate digest
MR, and never reaches a fixed nginx (infra-lups6: 21 replicas sat on 1.31.7,
vulnerable to nginx2root, for five weeks while the bead waited for a publish
that had already happened under the new name). The same index digest is served
by ghcr.io/nginx and public.ecr.aws/nginx, which is how the new name was
cross-checked.
"""

import json
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEAD = "nginxinc/nginx-unprivileged"
LIVE = "nginx/nginx-unprivileged"
MANIFEST_GLOBS = ("**/*.yml", "**/*.yaml")


def manifest_files():
    for pattern in MANIFEST_GLOBS:
        for path in ROOT.glob(pattern):
            if ".git" not in path.parts and "charts" not in path.parts:
                yield path


class NginxUnprivilegedNamespace(unittest.TestCase):
    def test_no_image_pins_the_frozen_nginxinc_namespace(self):
        offenders = [
            f"{path.relative_to(ROOT)}:{n}"
            for path in manifest_files()
            for n, line in enumerate(path.read_text(errors="replace").splitlines(), 1)
            if DEAD in line and "image" in line
        ]
        self.assertEqual(offenders, [])

    def test_renovate_lane_b_rule_names_the_live_namespace(self):
        rules = json.loads((ROOT / "renovate.json").read_text())["packageRules"]
        names = {name for rule in rules for name in rule.get("matchPackageNames", [])}
        self.assertIn(LIVE, names)
        self.assertNotIn(DEAD, names)

    def test_stream_values_regex_matches_the_live_pin(self):
        managers = json.loads((ROOT / "renovate.json").read_text())["customManagers"]
        stream = [m for m in managers if "/^stream/values\\.yml$/" in m["managerFilePatterns"]]
        text = (ROOT / "stream" / "values.yml").read_text()
        hits = [
            m.group("depName")
            for mgr in stream
            for pattern in mgr["matchStrings"]
            for m in re.finditer(pattern.replace("(?<", "(?P<"), text)  # JS -> Python named group
        ]
        self.assertEqual(hits, [LIVE])


if __name__ == "__main__":
    unittest.main()
