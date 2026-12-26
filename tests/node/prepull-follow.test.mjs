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

import { main, followed, gitPins, invokedDirectly, replacements, repoOf, Refusal, LOCKSTEP_FILE } from "../../tools/prepull-follow.mjs";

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

function write(dir, files) {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, ".."), { recursive: true });
    writeFileSync(join(dir, rel), text);
  }
}

function git(dir, ...args) {
  const r = spawnSync("git", ["-C", dir, ...args], { encoding: "utf-8" });
  assert.equal(r.status, 0, r.stderr);
}

// A checkout as Renovate leaves it: `files` committed, then `edits` written but not committed.
function repo(files, edits = {}) {
  const dir = mkdtempSync(join(tmpdir(), "prepull-follow-"));
  write(dir, files);
  git(dir, "init", "-q");
  git(dir, "add", "-A");
  git(dir, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-qm", "base");
  write(dir, edits);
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

// 2026-12-15 (infra-33onb, .199): Renovate 509344b4 moved envuassu Keycloak 26.8.2 to 26.8.3,
// a TAG bump. Matching by repo:tag found no pin for 26.8.2 and left the pre-puller stale.
const KC_OLD = `image: quay.io/keycloak/keycloak:26.8.2@${OLD}  # pin\n`;
const KC_NEW = `image: quay.io/keycloak/keycloak:26.8.3@${NEW}  # pin\n`;

// The derived sets' container shape, as tools/recovery-prepull-sync.py writes it.
const HELD = (name, ref) => `      - name: ${name}
        image: ${ref}
        imagePullPolicy: IfNotPresent
        command: ["/hold/busybox", "sleep", "2147483647"]
`;
const DERIVED = `      containers:
      # BEGIN derived
${HELD("keycloak", `quay.io/keycloak/keycloak:26.8.2@${OLD}`)}${HELD("curl", `alpine/curl:8.23.0@${OTHER}`)}      # END derived
`;

test("a tag bump in this change adds the new ref beside the old one", () => {
  const dir = repo(
    { "jump/seat-prepull/recovery-image-prepull.yml": DERIVED, "envuassu/keycloak/keycloak-sts.yml": KC_OLD },
    { "envuassu/keycloak/keycloak-sts.yml": KC_NEW },
  );
  try {
    const logs = [];
    assert.equal(main([dir], (m) => logs.push(m)), 0);
    const out = readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8");
    const held = HELD("keycloak", `quay.io/keycloak/keycloak:26.8.2@${OLD}`);
    assert.equal(out, DERIVED.replace(held, held + HELD("keycloak-2", `quay.io/keycloak/keycloak:26.8.3@${NEW}`)));
    assert.deepEqual(logs, [
      "prepull-follow: jump/seat-prepull/recovery-image-prepull.yml: " +
        "quay.io/keycloak/keycloak:26.8.2@sha256:aaaaaaaaaaaa + quay.io/keycloak/keycloak:26.8.3@sha256:bbbbbbbbbbbb",
    ]);
    // Run again: the new ref is held, so nothing more is added.
    assert.equal(main([dir], () => {}), 0);
    assert.equal(readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8"), out);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("a replacement pairs one removed ref with the one added ref of the same repository", () => {
  const r = replacements([[KC_OLD + `image: alpine/curl:8.23.0@${OTHER}\n`, KC_NEW + `image: alpine/curl:8.23.0@${OTHER}\n`]]);
  assert.deepEqual([...r], [[`quay.io/keycloak/keycloak:26.8.2@${OLD}`, `quay.io/keycloak/keycloak:26.8.3@${NEW}`]]);
});

test("a repository with two refs added or removed in one file pairs nothing", () => {
  const two = KC_NEW + `image: quay.io/keycloak/keycloak:26.9.0@${OTHER}\n`;
  assert.equal(replacements([[KC_OLD, two]]).size, 0);
  assert.equal(replacements([[two, KC_OLD]]).size, 0);
});

test("an untouched file pairs nothing", () => {
  assert.equal(replacements([[KC_OLD, KC_OLD]]).size, 0);
});

test("the same ref replaced two ways is refused, not guessed", () => {
  const other = `image: quay.io/keycloak/keycloak:26.9.0@${OTHER}\n`;
  assert.throws(() => replacements([[KC_OLD, KC_NEW], [KC_OLD, other]]), Refusal);
});

test("the same ref replaced the same way in two files is one replacement", () => {
  assert.equal(replacements([[KC_OLD, KC_NEW], [KC_OLD, KC_NEW]]).size, 1);
});

test("an old ref still pinned elsewhere in git keeps its entry, and the new one joins it", () => {
  // vmauth 2026-12-15: the operator's fronts run v1.157.0 while the pushgateway sidecar
  // pins v1.158.0; bumping only the sidecar must not move the fronts' cached image.
  const dir = repo(
    {
      "jump/seat-prepull/recovery-image-prepull.yml": PREPULL,
      "envuassu/keycloak/keycloak-sts.yml": KC_OLD,
      "keycloak/other.yml": KC_OLD,
    },
    { "envuassu/keycloak/keycloak-sts.yml": KC_NEW },
  );
  try {
    assert.equal(main([dir], () => {}), 0);
    const out = readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8");
    const kc = `      - name: keycloak\n        image: quay.io/keycloak/keycloak:26.8.2@${OLD}\n`;
    assert.equal(out, PREPULL.replace(kc, kc + `      - name: keycloak-2\n        image: quay.io/keycloak/keycloak:26.8.3@${NEW}\n`));
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("the lockstep pre-puller is Renovate's to rewrite, never this tool's", () => {
  // 2026-12-15, !3990: a QA-only digest bump of keycloak:latest added a keycloak-2 holder to
  // zot-critical-image-prepull.yml, which must mirror its consumers line for line.
  const kc = (d) => `image: zot.mdapi.ch/mdapi/keycloak:latest@${d}\n`;
  const lockstep = HELD("keycloak", `zot.mdapi.ch/mdapi/keycloak:latest@${OLD}`);
  const dir = repo(
    { [LOCKSTEP_FILE]: lockstep, "keycloak/keycloak-deploy.yml": kc(OLD), "qa/keycloak/keycloak-deploy.yml": kc(OLD) },
    { "qa/keycloak/keycloak-deploy.yml": kc(NEW) },
  );
  try {
    assert.equal(main([dir], () => {}), 0);
    assert.equal(readFileSync(join(dir, LOCKSTEP_FILE), "utf-8"), lockstep);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("a different tag of the same repository that this change did not touch is left alone", () => {
  // busybox: the pre-puller holds 1.38.0-musl, the rest of git pins plain 1.38.0.
  const pre = `image: busybox:1.38.0-musl@${OLD}\n`;
  const dir = repo(
    { "jump/seat-prepull/zot.yml": pre, "a.yml": `image: busybox:1.38.0@${OTHER}\n` },
    { "a.yml": `image: busybox:1.38.1@${NEW}\n` },
  );
  try {
    assert.equal(main([dir], () => {}), 0);
    assert.equal(readFileSync(join(dir, "jump/seat-prepull/zot.yml"), "utf-8"), pre);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("a change to the pre-puller itself or to tests/ is not a replacement source", () => {
  const dir = repo(
    { "jump/seat-prepull/recovery-image-prepull.yml": PREPULL, "tests/x.yml": KC_OLD },
    { "tests/x.yml": KC_NEW },
  );
  try {
    assert.equal(main([dir], () => {}), 0);
    const out = readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8");
    assert.equal(out, PREPULL);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("outside a git checkout the command fails instead of skipping the diff", () => {
  const dir = mkdtempSync(join(tmpdir(), "prepull-follow-nogit-"));
  write(dir, { "jump/seat-prepull/recovery-image-prepull.yml": PREPULL });
  try {
    const r = spawnSync("node", [SCRIPT, dir], { encoding: "utf-8", env: { ...process.env, GIT_CEILING_DIRECTORIES: tmpdir() } });
    assert.equal(r.status, 1);
    assert.match(r.stderr, /git/);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("a file this change adds or deletes is read as empty on that side", () => {
  const dir = repo(
    { "jump/seat-prepull/recovery-image-prepull.yml": PREPULL, "gone.yml": KC_OLD },
    { "new.yml": KC_NEW },
  );
  try {
    rmSync(join(dir, "gone.yml"));
    git(dir, "add", "-A");
    assert.equal(main([dir], () => {}), 0);
    const out = readFileSync(join(dir, "jump/seat-prepull/recovery-image-prepull.yml"), "utf-8");
    // gone.yml -> nothing and nothing -> new.yml are no pair in one file: left to the live tool.
    assert.equal(out, PREPULL);
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test("a fresh name skips names already taken", () => {
  const pre = DERIVED.replace(HELD("curl", `alpine/curl:8.23.0@${OTHER}`), HELD("keycloak-2", `alpine/curl:8.23.0@${OTHER}`));
  const r = followed(pre, new Map(), new Map([[`quay.io/keycloak/keycloak:26.8.2@${OLD}`, `quay.io/keycloak/keycloak:26.8.3@${NEW}`]]));
  assert.match(r.text, /- name: keycloak-3\n        image: quay\.io\/keycloak\/keycloak:26\.8\.3@/);
  assert.equal((r.text.match(/- name: /g) || []).length, 3);
});

test("the sibling block ends where the next container starts", () => {
  const r = followed(DERIVED, new Map(), new Map([[`alpine/curl:8.23.0@${OTHER}`, `alpine/curl:8.24.0@${NEW}`]]));
  assert.ok(r.text.endsWith(HELD("curl", `alpine/curl:8.23.0@${OTHER}`) + HELD("curl-2", `alpine/curl:8.24.0@${NEW}`) + "      # END derived\n"));
});

test("the repository of a ref keeps its registry and port and drops only the tag", () => {
  assert.equal(repoOf(`localhost:5000/app:1@${OLD}`), "localhost:5000/app");
  assert.equal(repoOf(`busybox:1.38.0@${OLD}`), "busybox");
});
