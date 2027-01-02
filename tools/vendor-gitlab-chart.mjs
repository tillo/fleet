#!/usr/bin/env node
// Vendor the upstream GitLab Helm chart into gitlab/charts/gitlab/.
//
// WHY THIS EXISTS (infra-h0xb)
// The core GitLab release lives in ns `bootstrap` and was hand-installed with
// `helm upgrade` -- outside Fleet and outside Renovate, so a GitLab CVE had no
// automated patch path. A Fleet bundle CANNOT reference the chart the normal way
// (`repo: https://charts.gitlab.io/ ; chart: gitlab`): Fleet embeds the chart's files
// into the Bundle it writes to etcd. Measured 2026-10-06 with fleet v0.16.1
// (`tools/ci/bundle-gate.py`'s exact invocation):
//
//     remote chart, untrimmed ...... 2,079,280 B   > the 1400 KiB FAIL mark
//     vendored, trimmed, stripped ..... 494,814 B  < the 800 KiB warn mark
//
// Only the CHART's files are embedded (gzipped, base64'd), so comments in
// gitlab/fleet.yaml or gitlab/values.yaml move that figure by zero bytes; re-vendoring
// is what changes it, and tools/ci/bundle-gate.py measures it.
//
// So the chart is vendored here, with the subcharts this estate does not use removed
// (KEEP_SUBCHARTS is what stays). The trim is not cosmetic -- it is the whole reason the
// bundle fits.
//
// ⛔ KEEPING THE TRIM HONEST. `helm template` HARD-FAILS if Chart.yaml lists a
// dependency whose directory is absent from charts/:
//     found in Chart.yaml, but missing in charts/ directory: cert-manager, ...
// so the dropped entries are removed from Chart.yaml and Chart.lock is deleted.
// A re-enable of a dropped subchart is therefore a silent no-op until it is added
// to KEEP_SUBCHARTS and re-vendored. That is accepted: this release sets every one
// of them disabled in values.yaml, and a chart version bump re-vendors from scratch.
//
// ⭐ IT ALSO REWRITES THE PIN. `gitlab/fleet.yaml`'s helm.version and the tree under
// charts/ are two halves of ONE fact — "the chart this bundle installs is <V>" — so this
// script writes both. `tests/test_gitlab_vendored_chart.py` fails the build while the
// two disagree, which is what makes an un-re-vendored Renovate MR unmergeable.
//
// USAGE (from the fleet checkout root: the root is the cwd)
//     node tools/vendor-gitlab-chart.mjs 10.4.1
//     node tools/vendor-gitlab-chart.mjs --from-tgz /path/to/gitlab-10.4.1.tgz 10.4.1
//
// Needs `helm` on PATH for the download path (offline re-vendor: use --from-tgz).
// Renovate runs the download path itself for minor and patch bumps (postUpgradeTasks,
// infra-4hna), from the copy its job installs at /tmp/renovate-tools/ (infra-ik4p.12).
// Node, not Python: the Renovate 45 image ships node and no python3 (infra-3oz8v).
// Node stdlib only; the archive is read in-process, so no `tar` binary is involved.

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import {
  cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync,
  rmSync, statSync, unlinkSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";

/** A refusal: the run must fail, not guess. */
export class Refusal extends Error {}

export const CHART_NAME = "gitlab";
export const CHART_REPO = "https://charts.gitlab.io/";

// The subcharts this release actually renders. Everything else upstream ships is
// dropped; keep this in step with gitlab/values.yaml, which disables the rest.
export const KEEP_SUBCHARTS = ["gitlab", "certmanager-issuer", "registry", "gitlab-runner"];

// Upstream ships developer-facing files that must never land in this repo.
// ⛔ CLAUDE.md/AGENTS.md are the dangerous ones: a vendored tree is the classic
// way an upstream agent-instructions file drags instructions into a new context.
// tests/test_gitlab_vendored_chart.py fails the build if any of these reappear.
const STRIP_NAMES = ["CLAUDE.md", "AGENTS.md", ".gitlab-ci.yml"];
const STRIP_PREFIXES = ["CONTRIBUTING", "CHANGELOG"];
const STRIP_DIRS = [".gitlab", ".github", ".circleci"];

// The one line in gitlab/fleet.yaml this script owns. Anchored to the helm block's
// two-space indent AND to a well-formed X.Y.Z, and required to match EXACTLY ONCE:
// a loose `version:` match could silently rewrite a different key, and no match at all
// would leave the pin and the tree disagreeing. So both cases are hard failures here.
const PIN_RE = /^( {2}version: )(\d+\.\d+\.\d+)$/gm;
const VERSION_RE = /^\d+\.\d+\.\d+$/;

// Provenance marker. Doubles as the machine-readable answer to "which trees are
// vendored?" for lint.py / tests/fleetlib.py, which must not lint or Renovate-scan
// 200 upstream YAML files as if they were estate manifests.
export const markerText = ({ version, sha256 }) => `\
# Machine-readable provenance for the vendored chart beside this file.
#
# Written by tools/vendor-gitlab-chart.mjs -- do not edit by hand.
#
# ⛔ The directory this file sits in (gitlab/charts/) holds an UPSTREAM tree.
# lint.py and tests/fleetlib.py use this marker to exclude it: none of the YAML
# under here is an estate manifest, and none of its images is ours to track.
#
# The chart's Chart.yaml is the source of truth for the version; this file says
# where it came from. tools/vendor-gitlab-chart.mjs rewrites both together.
chart: gitlab/gitlab
version: ${version}
source: ${CHART_REPO}
sha256: ${sha256}
`;

// ---------------------------------------------------------------------------
// The archive is UNTRUSTED upstream content. It is read in-process, and only regular
// files and directories with plain relative paths are accepted: a link, a device, an
// absolute path or a `..` segment refuses the whole archive (the equivalent of
// Python's tarfile filter="data" plus a copy that never follows a symlink).

const cstr = (buf) => {
  const nul = buf.indexOf(0);
  return buf.subarray(0, nul < 0 ? buf.length : nul).toString("utf-8");
};

function octal(field) {
  if (field[0] & 0x80) throw new Refusal("tar: base-256 size field is not supported");
  const s = cstr(field).trim();
  if (!/^[0-7]*$/.test(s)) throw new Refusal(`tar: bad octal field ${JSON.stringify(s)}`);
  return s ? parseInt(s, 8) : 0;
}

export function safePath(raw) {
  const path = raw.replace(/^(\.\/)+/, "").replace(/\/+$/, "");
  const parts = path.split("/");
  if (path.startsWith("/") || parts.some((p) => p === ".." || p === "" || p === ".")) {
    throw new Refusal(`tar: refusing member path ${JSON.stringify(raw)}`);
  }
  return path;
}

function paxPath(data) {
  let path;
  for (const rec of data.toString("utf-8").split("\n")) {
    const m = /^\d+ path=(.*)$/s.exec(rec);
    if (m) path = m[1];
  }
  return path;
}

// The raw header records, in order: {h, type, data}. Stops at the zero end block.
function* tarRecords(buf) {
  for (let off = 0; off + 512 <= buf.length;) {
    const h = buf.subarray(off, off + 512);
    if (h.every((b) => b === 0)) return;
    const size = octal(h.subarray(124, 136));
    yield { h, type: String.fromCharCode(h[156] || 0x30), data: buf.subarray(off + 512, off + 512 + size) };
    off += 512 + Math.ceil(size / 512) * 512;
  }
}

function headerName(h) {
  const name = cstr(h.subarray(0, 100));
  const ustar = cstr(h.subarray(257, 263)).startsWith("ustar");
  const prefix = ustar ? cstr(h.subarray(345, 500)) : "";
  return prefix ? `${prefix}/${name}` : name;
}

// Metadata records name the NEXT member: pax `x` (path=), GNU `L` (long name). A pax
// `g` (global) record carries nothing this reader uses.
const LONG_NAME = {
  x: (data, previous) => paxPath(data) ?? previous,
  L: (data) => cstr(data),
  g: (_, previous) => previous,
};
const MEMBER_TYPE = { 0: "file", 5: "dir" };

/** Parse a tar buffer into [{path, type: "file"|"dir", mode, data}]. */
export function tarEntries(buf) {
  const out = [];
  let longName;
  for (const { h, type, data } of tarRecords(buf)) {
    if (Object.hasOwn(LONG_NAME, type)) {
      longName = LONG_NAME[type](data, longName);
      continue;
    }
    const name = longName ?? headerName(h);
    longName = undefined;
    if (!Object.hasOwn(MEMBER_TYPE, type)) throw new Refusal(`tar: refusing member ${JSON.stringify(name)} of type ${JSON.stringify(type)}`);
    out.push({ path: safePath(name), type: MEMBER_TYPE[type], mode: octal(h.subarray(100, 108)), data });
  }
  return out;
}

export function extractTgz(tgz, dest) {
  for (const e of tarEntries(gunzipSync(readFileSync(tgz)))) {
    const target = join(dest, e.path);
    if (e.type === "dir") {
      mkdirSync(target, { recursive: true });
      continue;
    }
    mkdirSync(dirname(target), { recursive: true });
    // Like filter="data": no setuid/setgid/sticky, no group/other write, owner can read+write.
    writeFileSync(target, e.data, { mode: (e.mode & 0o755) | 0o600 });
  }
}

// ---------------------------------------------------------------------------
// Chart.yaml's `dependencies:` is a block sequence at indent 0 ("- name: x"), so the
// block ends at the first indent-0 line that is not a list item. Line-based on
// purpose: everything outside the dependency block must stay byte-identical to
// upstream, so a re-vendor diff shows only real upstream changes.

export function depField(item, key) {
  for (const line of item) {
    const body = line.startsWith("- ") ? line.slice(2) : line;
    const m = new RegExp(`^\\s*${key}:\\s*(\\S+)`).exec(body);
    if (m) return m[1];
  }
  return null;
}

function depItems(block) {
  const items = [];
  for (const line of block) {
    if (line.startsWith("- ")) items.push([line]);
    else if (items.length) items.at(-1).push(line);
  }
  return items;
}

/** Return [newText, kept, dropped] for a Chart.yaml text. */
export function trimDependencies(text) {
  const lines = text.split("\n");
  const start = lines.findIndex((l) => l.startsWith("dependencies:"));
  if (start < 0) throw new Refusal("Chart.yaml has no top-level dependencies: block -- upstream layout changed");
  const after = lines.slice(start + 1);
  const len = after.findIndex((l) => l.trim() && !l.startsWith("- ") && !l.startsWith(" "));
  const end = len < 0 ? after.length : len;
  const block = after.slice(0, end);
  const tail = after.slice(end);

  const kept = [];
  const dropped = [];
  for (const item of depItems(block)) {
    const name = depField(item, "name");
    if (!name) throw new Refusal(`unparsable dependency entry: ${JSON.stringify(item)}`);
    (KEEP_SUBCHARTS.includes(name) ? kept : dropped).push([name, item]);
  }
  const body = [...lines.slice(0, start + 1), ...kept.flatMap(([, it]) => it), ...tail];
  return [body.join("\n"), kept.map(([n]) => n), dropped.map(([n]) => n)];
}

const isJunkFile = (name) => STRIP_NAMES.includes(name) || STRIP_PREFIXES.some((p) => name.startsWith(p));

function walk(root, rel = "") {
  const out = [];
  for (const d of readdirSync(join(root, rel), { withFileTypes: true })) {
    const r = rel ? `${rel}/${d.name}` : d.name;
    out.push({ rel: r, name: d.name, dir: d.isDirectory() });
    if (d.isDirectory()) out.push(...walk(root, r));
  }
  return out;
}

export function stripJunk(root) {
  const removed = [];
  // Deepest first, so a junk file inside a junk directory is listed before the directory goes.
  const entries = walk(root).sort((a, b) => b.rel.split("/").length - a.rel.split("/").length);
  for (const e of entries) {
    if (e.dir && STRIP_DIRS.includes(e.name)) {
      removed.push(`${e.rel}/`);
      rmSync(join(root, e.rel), { recursive: true });
    } else if (!e.dir && isJunkFile(e.name)) {
      removed.push(e.rel);
      unlinkSync(join(root, e.rel));
    }
  }
  return removed.sort();
}

export function trimSubcharts(chartDir) {
  const dropped = [];
  for (const name of readdirSync(join(chartDir, "charts")).sort()) {
    if (!KEEP_SUBCHARTS.includes(name)) {
      dropped.push(name);
      rmSync(join(chartDir, "charts", name), { recursive: true });
    }
  }
  return dropped;
}

/** Point gitlab/fleet.yaml's helm.version at `version`; return [newText, oldVersion]. */
export function rewritePin(text, version, label = "gitlab/fleet.yaml") {
  const matches = [...text.matchAll(PIN_RE)];
  if (matches.length !== 1) {
    throw new Refusal(`expected exactly one '  version: X.Y.Z' line in ${label}, found ${matches.length} -- refusing to guess which one is the helm pin`);
  }
  return [text.replace(PIN_RE, (_, lead) => lead + version), matches[0][2]];
}

function pull(version, work) {
  // --repo, not a named `gitlab/` repo: neither the jump seat nor Renovate's
  // postUpgradeTasks container has run `helm repo add`.
  execFileSync("helm", ["pull", CHART_NAME, "--repo", CHART_REPO, "--version", version, "--destination", work],
    { stdio: "inherit" });
  const tgzs = readdirSync(work).filter((f) => f.startsWith(`${CHART_NAME}-`) && f.endsWith(".tgz"));
  if (tgzs.length !== 1) throw new Refusal(`expected exactly one pulled tgz, found ${JSON.stringify(tgzs)}`);
  return join(work, tgzs[0]);
}

export function parseArgs(argv) {
  let fromTgz;
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--from-tgz" && i + 1 < argv.length) fromTgz = argv[++i];
    else rest.push(argv[i]);
  }
  if (rest.length !== 1 || !VERSION_RE.test(rest[0])) {
    throw new Refusal(`usage: vendor-gitlab-chart [--from-tgz FILE] X.Y.Z (got ${JSON.stringify(argv)})`);
  }
  return { version: rest[0], fromTgz };
}

function chartVersion(chartYaml) {
  return /^version:\s*(\S+)/m.exec(chartYaml)?.[1];
}

/** Copy the trimmed tree and its marker into the checkout, then move the pin. */
function install(repo, src, version, sha256) {
  const fleetYaml = join(repo, "gitlab", "fleet.yaml");
  const [pinned, previous] = rewritePin(readFileSync(fleetYaml, "utf-8"), version);
  const parent = join(repo, "gitlab", "charts");
  const dest = join(parent, CHART_NAME);
  mkdirSync(parent, { recursive: true });
  rmSync(dest, { recursive: true, force: true });
  cpSync(src, dest, { recursive: true });
  writeFileSync(join(parent, ".vendored"), markerText({ version, sha256 }), "utf-8");
  // LAST, and only once the tree it describes is on disk: a run that died above
  // would otherwise leave the pin naming a version the tree is not.
  if (previous !== version) writeFileSync(fleetYaml, pinned, "utf-8");
  return previous;
}

function prepare(tgz, work, version) {
  extractTgz(tgz, join(work, "x"));
  const src = join(work, "x", CHART_NAME);
  if (!existsSync(src) || !statSync(src).isDirectory()) throw new Refusal(`${tgz} does not contain a ${CHART_NAME}/ directory`);
  const found = chartVersion(readFileSync(join(src, "Chart.yaml"), "utf-8"));
  if (found !== version) throw new Refusal(`archive is ${found} but version argument is ${version}`);
  const stripped = stripJunk(src);
  const dropped = trimSubcharts(src);
  const [chartYaml, kept, depDropped] = trimDependencies(readFileSync(join(src, "Chart.yaml"), "utf-8"));
  writeFileSync(join(src, "Chart.yaml"), chartYaml, "utf-8");
  if (existsSync(join(src, "Chart.lock"))) {
    // A stale lock lists the dropped dependencies and helm refuses to render.
    unlinkSync(join(src, "Chart.lock"));
    stripped.push("Chart.lock");
  }
  return { src, stripped, dropped, kept, depDropped };
}

function report(log, r) {
  const more = r.stripped.length > 4 ? " ..." : "";
  log(`vendored gitlab/gitlab ${r.version} -> gitlab/charts/gitlab`);
  log(`  subcharts kept:    ${r.kept.join(", ")}`);
  log(`  subcharts dropped: ${r.dropped.join(", ")}`);
  log(`  dependencies dropped from Chart.yaml: ${r.depDropped.join(", ")}`);
  log(`  files stripped: ${r.stripped.length} (${r.stripped.slice(0, 4).join(", ")}${more})`);
  log(`  sha256(archive): ${r.sha256}`);
  log(`  gitlab/fleet.yaml helm.version: ${r.previous} -> ${r.version}${r.previous === r.version ? " (unchanged)" : ""}`);
  log("");
  log("  NEXT: the rendered output must be unchanged -- run tools/ci/render-bundles.py");
  log("  and diff. Then `git add -A gitlab/` for both halves in ONE commit.");
}

// The checkout is the CWD, never this file's location (infra-ik4p.12): Renovate runs
// the copy the renovate job installs at /tmp/renovate-tools/, in the checkout it is
// updating, and the allow-list admits only that copy, so a listed repo cannot supply its
// own script. main() refuses any cwd that has no gitlab/fleet.yaml.
export function main(argv, { cwd = process.cwd(), fetchChart = pull, log = console.log } = {}) {
  const { version, fromTgz } = parseArgs(argv);
  const fleetYaml = join(cwd, "gitlab", "fleet.yaml");
  if (!existsSync(fleetYaml) || !statSync(fleetYaml).isFile()) {
    throw new Refusal(`no gitlab/fleet.yaml under ${cwd} -- run this from the fleet checkout root`);
  }
  const work = mkdtempSync(join(tmpdir(), "vendor-gitlab-"));
  try {
    const tgz = fromTgz ?? fetchChart(version, work);
    if (!existsSync(tgz) || !statSync(tgz).isFile()) throw new Refusal(`no chart archive at ${tgz}`);
    const sha256 = createHash("sha256").update(readFileSync(tgz)).digest("hex");
    const r = prepare(tgz, work, version);
    const previous = install(cwd, r.src, version, sha256);
    report(log, { ...r, version, sha256, previous });
    return 0;
  } finally {
    rmSync(work, { recursive: true });
  }
}

// Run as a command only when this file IS argv[1]; imported (a test, `node -e`), it
// only exports. argv[1] may be missing or not a path at all, which is "not us".
function invokedDirectly() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}
if (invokedDirectly()) {
  try {
    process.exit(main(process.argv.slice(2)));
  } catch (e) {
    console.error(`vendor-gitlab-chart: ${e instanceof Refusal ? e.message : e.stack}`);
    process.exit(1);
  }
}

