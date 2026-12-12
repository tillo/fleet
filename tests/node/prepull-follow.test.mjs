// tools/prepull-follow.mjs moves a pre-puller's digest in step with the git pin Renovate bumped.
//
// 2026-12-07 (infra-r9mzd.130/.142): Renovate's 3acaa399 moved envuassu Keycloak 26.8.2 to a
// new digest; the recovery pre-puller kept the old one and RecoveryImageNotPrepulled fired
// until a hand run of tools/recovery-prepull-sync.py. Renovate now runs this in its own MR.
// It must replace exactly the lagging digest, keep every other line, and refuse when a tag
// is pinned to two different digests in git (the pre-puller would need both).
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { main, followed, gitPins, invokedDirectly, Refusal } from "../../tools/prepull-follow.mjs";

const OLD = "sha256:" + "a".repeat(64);
const NEW = "sha256:" + "b".repeat(64);
const OTHER = "sha256:" + "c".repeat(64);
const PREPULL = `spec:
  containers:
      - name: keycloak
        image: quay.io/keycloak/keycloak:26.8.2@${OLD}
      - name: curl
        image: alpine/curl:8.23.0@${OTHER}
      - name: postgresql
        image: ghcr.io/cloudnative-pg/postgresql:18-standard-bookworm@${OLD}
`;

function repo(files) {
  const dir = mkdtempSync(join(tmpdir(), "prepull-follow-"));
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
  return dir;
}

test("a bumped git pin moves the pre-puller's digest and nothing else", () => {
  const dir = repo({
    "jump/seat-prepull/recovery-image-prepull.yml": PREPULL,
    "envuassu/keycloak/keycloak-sts.yml": `image: quay.io/keycloak/keycloak:26.8.2@${NEW}  # pin\n`,
    "envuassu/keycloak/curl.yml": `image: alpine/curl:8.23.0@${OTHER}\n`,
  });
  try {
    const logs = [];
    assert.equal(main([dir], (m) => logs.push(m)), 0);
    const out = readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8");
    assert.equal(out, PREPULL.replace(`keycloak:26.8.2@${OLD}`, `keycloak:26.8.2@${NEW}`));
    assert.deepEqual(logs, [
      "prepull-follow: jump/seat-prepull/recovery-image-prepull.yml: " +
        "quay.io/keycloak/keycloak:26.8.2 sha256:aaaaaaaaaaaa -> sha256:bbbbbbbbbbbb",
    ]);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("an image with no git pin (CNPG picks it by tag) is left to the live tool", () => {
  const pins = gitPins([["cnpg/cluster.yml", "imageName: ghcr.io/cloudnative-pg/postgresql:18-standard-bookworm\n"]]);
  assert.equal(followed(PREPULL, pins).text, PREPULL);
});

test("in sync means no write and exit 0", () => {
  const dir = repo({
    "jump/seat-prepull/recovery-image-prepull.yml": PREPULL,
    "envuassu/keycloak/keycloak-sts.yml": `image: quay.io/keycloak/keycloak:26.8.2@${OLD}\n`,
  });
  try {
    const logs = [];
    assert.equal(main([dir], (m) => logs.push(m)), 0);
    assert.match(logs.join("\n"), /in step/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("two different git digests for one tag is refused, not guessed", () => {
  const pins = gitPins([
    ["a.yml", `image: quay.io/keycloak/keycloak:26.8.2@${NEW}\n`],
    ["b.yml", `image: quay.io/keycloak/keycloak:26.8.2@${OTHER}\n`],
  ]);
  assert.throws(() => followed(PREPULL, pins), Refusal);
});

test("docker.io/library spellings name the same image", () => {
  const pins = gitPins([["x.yml", `image: docker.io/library/busybox:1.38.0-musl@${NEW}\n`]]);
  const pre = `image: busybox:1.38.0-musl@${OLD}\n`;
  assert.equal(followed(pre, pins).text, `image: busybox:1.38.0-musl@${NEW}\n`);
});

// Renovate runs the script as a command; prove the command path, exit codes included.
const SCRIPT = fileURLToPath(new URL("../../tools/prepull-follow.mjs", import.meta.url));

test("run as a command it follows the pin and exits 0", () => {
  const dir = repo({
    "jump/seat-prepull/recovery-image-prepull.yml": PREPULL,
    "envuassu/keycloak/keycloak-sts.yml": `image: quay.io/keycloak/keycloak:26.8.2@${NEW}\n`,
  });
  try {
    const r = spawnSync("node", [SCRIPT, dir], { encoding: "utf-8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /keycloak:26\.8\.2 sha256:aaaaaaaaaaaa -> sha256:bbbbbbbbbbbb/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("run as a command a refusal exits 1 and says why", () => {
  const dir = repo({
    "jump/seat-prepull/recovery-image-prepull.yml": PREPULL,
    "a.yml": `image: quay.io/keycloak/keycloak:26.8.2@${NEW}\n`,
    "b.yml": `image: quay.io/keycloak/keycloak:26.8.2@${OTHER}\n`,
  });
  try {
    const r = spawnSync("node", [SCRIPT, dir], { encoding: "utf-8" });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /pinned to 2 digests/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("only the script itself counts as being run directly", () => {
  assert.equal(invokedDirectly(SCRIPT), true);
  assert.equal(invokedDirectly(fileURLToPath(import.meta.url)), false);
  assert.equal(invokedDirectly(undefined), false);
  assert.equal(invokedDirectly("/no/such/file"), false);
});
