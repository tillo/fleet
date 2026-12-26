#!/usr/bin/env python3
"""The image repos' SHA re-pin is on the bot's allow-list, and nothing else rides on it.

An image repo's renovate.json runs `node /tmp/renovate-tools/repin-sha256.mjs
{{{depName}}}` after every update, so a version+SHA pair (gh, node, herdr, clamav,
step-cli) lands with its SHA re-pinned instead of failing `sha256sum -c` (jump-bastion
!64, !66 on 2026-11-02). The script is THIS repo's tools/repin-sha256.mjs, installed by
the renovate job's before_script: the image repos used to carry their own copy as
bin/repin_sha256.py, which let any listed repo run its own code under the bot token
(infra-ik4p.1). Renovate tests the TEMPLATED command against RENOVATE_ALLOWED_COMMANDS,
and a miss is an artifact error on the MR, not a failed pipeline. The bot runs the
command through a shell, so a depName is admitted only from a charset with no shell
meaning. Node, not python3: the Renovate 45 image ships no python3 (infra-3oz8v).
"""

from __future__ import annotations

import json
import re
import subprocess
import unittest

import yaml

import fleetlib

SCRIPT = "tools/repin-sha256.mjs"
INSTALLED = "/tmp/renovate-tools/repin-sha256.mjs"
TEMPLATE = "node %s {{{depName}}}" % INSTALLED
# Every depName jump-bastion's Renovate updates: the Dockerfile `# renovate:` pins, its
# base images, and the npm/pip packages (the task runs on every update; the script is a
# no-op for those). Taken from the repo and its open MRs on 2026-11-03.
DEP_NAMES = (
    "cli/cli", "node", "herdrdev/herdr", "herdr-core", "go.podman.io/skopeo",
    "google.golang.org/grpc", "golang.org/x/crypto",
    "gitlab.mdapi.ch/mdapi/dependency_proxy/containers/debian",
    "@earendil-works/pi-coding-agent", "tree-sitter-language-pack",
    # mdapi/docker-mailserver (infra-ik4p.1): its two pins and its frozen base
    # (the base moved to zot with the same digest, infra-8f4.54).
    "Cisco-Talos/clamav", "smallstep/cli", "zot.mdapi.ch/mdapi/docker-mailserver",
    "docker/dockerfile",
    # The rest of the rollout: chrony, kubernetes-mcp-server (Go modules), stream-mcp and
    # horizon-mcp (npm), wan-speedtest (a custom datasource), and their docker bases.
    "chrony/chrony", "github.com/containers/kubernetes-mcp-server", "golang.org/x/net",
    "golang.org/x/text", "oras.land/oras-go/v2", "github.com/containerd/containerd",
    "golang", "supergateway", "@evertrust/stream-mcp", "@evertrust/horizon-mcp", "npm",
    "ookla-speedtest", "debian",
    # horizon-ciphertrust is a maven project, and a maven depName is `groupId:artifactId`.
    "org.javassist:javassist", "ch.tillo.tink:tink-ciphertrust",
    "org.apache.maven.plugins:maven-jar-plugin", "maven",
    # A docker image on a registry that has a port.
    "registry.example:5000/team/image",
)
HOSTILE = (
    "node; id", "node && id", "$(id)", "`id`", "node | sh", "node > /tmp/x",
    "node --dockerfile /etc/passwd", "-h", "node\nid", "'node'",
)


def renovate_job() -> dict:
    ci = yaml.safe_load((fleetlib.repo_root() / ".gitlab-ci.yml").read_text(encoding="utf-8"))
    return ci["renovate"]


def allow_list() -> list[str]:
    return json.loads(renovate_job()["variables"]["RENOVATE_ALLOWED_COMMANDS"]["value"])


def allowed(cmd: str) -> bool:
    return any(re.search(p, cmd) for p in allow_list())


class RepinSha256IsAllowed(unittest.TestCase):
    def test_every_real_dep_name_is_admitted(self):
        for dep in DEP_NAMES:
            with self.subTest(dep=dep):
                self.assertTrue(allowed(TEMPLATE.replace("{{{depName}}}", dep)))

    def test_nothing_but_a_dep_name_is_admitted(self):
        for dep in HOSTILE:
            with self.subTest(dep=dep):
                self.assertFalse(allowed(TEMPLATE.replace("{{{depName}}}", dep)))
        self.assertFalse(allowed("sh -c 'node %s node'" % INSTALLED))
        self.assertFalse(allowed("node %s" % INSTALLED))
        for flag in ("-e 'require(1)'", "--eval x", "--require /tmp/x.js", "-r /tmp/x.js"):
            with self.subTest(flag=flag):
                self.assertFalse(allowed("node %s %s node" % (flag, INSTALLED)))

    def test_the_script_refuses_exactly_what_the_allow_list_refuses(self):
        # Two copies of one charset: a depName the bot admits but the script refuses is
        # an artifact error on every such MR (the maven `groupId:artifactId` gap).
        # The script's own check, asked of the script itself (node evaluates its regex).
        probe = ("const {DEP_NAME} = await import(process.argv[1]);"
                 "console.log(JSON.stringify(JSON.parse(process.argv[2]).map(d => DEP_NAME.test(d))))")
        deps = list(DEP_NAMES + HOSTILE)
        out = subprocess.run(
            ["node", "--input-type=module", "-e", probe,
             (fleetlib.repo_root() / SCRIPT).as_uri(), json.dumps(deps)],
            check=True, capture_output=True, text=True).stdout
        for dep, admitted in zip(deps, json.loads(out)):
            with self.subTest(dep=dep):
                self.assertEqual(admitted, allowed(TEMPLATE.replace("{{{depName}}}", dep)))

    def test_no_repo_supplied_script_is_admitted(self):
        # The command must name the copy this job installs, never a path inside the
        # repo being updated: that file is whatever the repo's main holds.
        for path in ("bin/repin-sha256.mjs", "./repin-sha256.mjs", SCRIPT,
                     "/tmp/renovate-tools/../x.mjs", "renovate-tools/repin-sha256.mjs"):
            with self.subTest(path=path):
                self.assertFalse(allowed("node %s node" % path))

    def test_only_node_commands_are_admitted(self):
        # The Renovate 45 image has no python3 (infra-3oz8v): a python3 entry could
        # only ever fail, and silently, so the list holds node commands and nothing else.
        self.assertEqual([p for p in allow_list() if not p.startswith("^node /tmp/renovate-tools/")], [])
        self.assertFalse(any("python" in line for line in renovate_job()["before_script"]))

    def test_the_job_installs_this_repos_script_where_the_command_names_it(self):
        install = "install -D -m 0555 %s %s" % (SCRIPT, INSTALLED)
        self.assertIn(install, renovate_job()["before_script"])
        self.assertTrue((fleetlib.repo_root() / SCRIPT).is_file())


if __name__ == "__main__":
    unittest.main()
