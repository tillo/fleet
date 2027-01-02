#!/usr/bin/env node
// prepull-follow [<repo root>]: move the pre-pullers' digests in step with the git pins.
//
// jump/seat-prepull/ keeps the estate's recovery images cached on every node BY DIGEST.
// When Renovate bumps a git-pinned image's digest, the pods roll onto the new one and the
// pre-puller keeps the old one, so RecoveryImageNotPrepulled fires until someone runs
// tools/recovery-prepull-sync.py by hand (2026-12-07, Renovate 3acaa399, envuassu Keycloak;
// infra-r9mzd.130, .142). Renovate now runs this as a postUpgradeTask in its own MR, so the
// pre-puller moves in the same merge; tests/test_prepull_follows_git_pins.py is the gate.
//
//   * for every `repo:tag@digest` in jump/seat-prepull/*.yml, look up the digests the rest
//     of the repo pins for that `repo:tag`;
//   * none: leave it (images pulled by tag, like CNPG's postgresql, belong to the live tool);
//   * one, different: replace the digest in place, nothing else changes;
//   * two or more different digests: refuse. The pre-puller would need both, and adding a
//     container is the live tool's job (it names them), not a guess here.
//
// A TAG bump leaves no pin for the old repo:tag, so the rule above cannot see it (2026-12-15,
// Renovate 509344b4: envuassu Keycloak 26.8.2 -> 26.8.3; infra-33onb, infra-r9mzd.199). For
// those it reads THIS change, the working tree against HEAD, which is how Renovate leaves the
// checkout when it runs the task:
//   * in each changed file, a repository with exactly one ref removed and one added is a
//     replacement old -> new; one old ref replaced two different ways is refused;
//   * a pre-puller container holding a replaced old ref gets a sibling, a copy of its block
//     with the new ref and a fresh name, right after it. The old ref STAYS: git cannot tell
//     whether something it does not pin still runs it (30a1c491 moved the pushgateway
//     sidecar to vmauth v1.158.0 while the operator's fronts kept v1.157.0). The live tool,
//     run by f/... on a schedule (infra-r9mzd.200), drops what no pod runs any more.
//   * never in LOCKSTEP_FILE: its lines mirror a fixed consumer list line for line and Renovate
//     rewrites them in place; a sibling there is an image no consumer pins. A repo:tag shared
//     with a non-consumer (qa/keycloak pins mdapi/keycloak:latest too) made one on !3990.
//
// It lives HERE and the renovate job installs it at /tmp/renovate-tools/prepull-follow.mjs,
// the only path RENOVATE_ALLOWED_COMMANDS admits for it (infra-ik4p.1 pattern).
// Node, not Python: the Renovate 45 image ships node and no python3 (infra-3oz8v).

import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const PREPULL_DIR = "jump/seat-prepull";
export const LOCKSTEP_FILE = `${PREPULL_DIR}/zot-critical-image-prepull.yml`;
const REF = /((?:[a-z0-9.-]+(?::\d+)?\/)?[a-z0-9._/-]+:[A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})/g;
const SKIP_DIRS = new Set([".git", "node_modules", "tests"]);

/** A refusal: the task must fail, not guess. */
export class Refusal extends Error {}

/** docker.io/library/x:t and x:t are the same image. */
export function normal(ref) {
  return ref.replace(/^(docker\.io\/)?(library\/)?/, "");
}

/** Map normal(repo:tag) -> Set of digests pinned by the given [path, text] pairs. */
export function gitPins(files) {
  const pins = new Map();
  for (const [, text] of files) {
    for (const m of text.matchAll(REF)) {
      const key = normal(m[1]);
      if (!pins.has(key)) pins.set(key, new Set());
      pins.get(key).add(m[2]);
    }
  }
  return pins;
}

/** Set of normal(repo:tag)@digest refs in `text`. */
function refsIn(text) {
  return new Set([...text.matchAll(REF)].map((m) => `${normal(m[1])}@${m[2]}`));
}

/** repo of a normal `repo:tag@digest` (a registry port has no `@` after it, a tag does). */
export function repoOf(full) {
  return full.slice(0, full.lastIndexOf(":", full.indexOf("@")));
}

/** Map repo -> refs in `a` and not in `b`. */
function onlyIn(a, b) {
  const byRepo = new Map();
  for (const ref of a) {
    if (b.has(ref)) continue;
    const repo = repoOf(ref);
    byRepo.set(repo, [...(byRepo.get(repo) || []), ref]);
  }
  return byRepo;
}

/** Map old ref -> new ref, from [base text, new text] pairs of the files this change touched. */
export function replacements(changes) {
  const out = new Map();
  for (const [base, next] of changes) {
    const was = refsIn(base), now = refsIn(next);
    const added = onlyIn(now, was);
    for (const [repo, removed] of onlyIn(was, now)) {
      const put = added.get(repo) || [];
      if (removed.length !== 1 || put.length !== 1) continue;
      const [old] = removed, [neu] = put;
      if (out.has(old) && out.get(old) !== neu) {
        throw new Refusal(`${old} is replaced by both ${out.get(old)} and ${neu}; run tools/recovery-prepull-sync.py`);
      }
      out.set(old, neu);
    }
  }
  return out;
}

/** {text, moves}: lagging digests moved to their single git pin, tag bumps added beside. */
export function followed(text, pins, replaced = new Map()) {
  const moved = digestsFollowed(text, pins);
  const added = tagBumpsAdded(moved.text, replaced);
  return { text: added.text, moves: [...moved.moves, ...added.moves] };
}

function digestsFollowed(text, pins) {
  const moves = [];
  const out = text.replace(REF, (whole, ref, digest) => {
    const want = pins.get(normal(ref));
    if (!want || want.has(digest)) return whole;
    if (want.size !== 1) {
      throw new Refusal(`${ref} is pinned to ${want.size} digests in git; run tools/recovery-prepull-sync.py`);
    }
    const [next] = want;
    moves.push(`${ref} ${digest.slice(0, 19)} -> ${next.slice(0, 19)}`);
    return `${ref}@${next}`;
  });
  return { text: out, moves };
}

const NAME = /^(\s*)- name: (\S+)\s*$/;

/** Start..end line indexes of each `- name:` container block. */
function blocks(lines) {
  const starts = lines.flatMap((l, i) => (NAME.test(l) ? [i] : []));
  return starts.map((start) => {
    const indent = lines[start].match(NAME)[1];
    let end = start + 1;
    while (end < lines.length && lines[end].startsWith(`${indent}  `)) end++;
    return [start, end];
  });
}

function freshName(name, taken) {
  let n = 2;
  while (taken.has(`${name}-${n}`)) n++;
  return `${name}-${n}`;
}

/** A copy of the block lines[start..end) holding `next` under a fresh name. */
function sibling(lines, [start, end], full, next, taken) {
  const [, indent, name] = lines[start].match(NAME);
  const fresh = freshName(name, taken);
  taken.add(fresh);
  const copy = lines.slice(start, end).map((l) => l.replace(REF, (w, ref, d) => (`${normal(ref)}@${d}` === full ? next : w)));
  copy[0] = `${indent}- name: ${fresh}\n`;
  return copy;
}

function tagBumpsAdded(text, replaced) {
  const lines = text.split(/(?<=\n)/);
  const held = refsIn(text);
  const taken = new Set(lines.flatMap((l) => (NAME.test(l) ? [l.match(NAME)[2]] : [])));
  const moves = [];
  for (const span of blocks(lines).reverse()) {
    const body = lines.slice(...span).join("");
    for (const full of refsIn(body)) {
      const next = replaced.get(full);
      if (!next || held.has(next)) continue;
      held.add(next);
      lines.splice(span[1], 0, ...sibling(lines, span, full, next, taken));
      moves.push(`${shortRef(full)} + ${shortRef(next)}`);
    }
  }
  return { text: lines.join(""), moves: moves.reverse() };
}

function shortRef(full) {
  return full.slice(0, full.indexOf("@") + 20);
}

/** [base text, new text] of every file this change touched, prepull and tests/ excluded. */
export function changedFiles(root) {
  const git = (...args) => execFileSync("git", ["-C", root, ...args], { encoding: "utf-8", maxBuffer: Infinity });
  return git("diff", "--name-status", "--no-renames", "HEAD")
    .split("\n")
    .filter(Boolean)
    .map((line) => line.split("\t"))
    .filter(([, rel]) => !rel.startsWith(`${PREPULL_DIR}/`) && !rel.startsWith("tests/"))
    .map(([status, rel]) => [
      status === "A" ? "" : git("show", `HEAD:${rel}`),
      status === "D" ? "" : readFileSync(join(root, rel), "utf-8"),
    ]);
}

function* walk(dir) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const p = join(dir, name);
    if (statSync(p).isDirectory()) yield* walk(p);
    else if (/\.(ya?ml|json)$/.test(name)) yield p;
  }
}

export function main(argv, log = console.log) {
  const root = argv[0] || process.cwd();
  const prepull = [], others = [];
  for (const p of walk(root)) {
    const rel = relative(root, p);
    (rel.startsWith(`${PREPULL_DIR}/`) ? prepull : others).push([rel, readFileSync(p, "utf-8")]);
  }
  const pins = gitPins(others);
  const replaced = replacements(changedFiles(root));
  let moved = 0;
  for (const [rel, text] of prepull) {
    const r = followed(text, pins, rel === LOCKSTEP_FILE ? new Map() : replaced);
    if (r.moves.length === 0) continue;
    writeFileSync(join(root, rel), r.text, "utf-8");
    for (const m of r.moves) log(`prepull-follow: ${rel}: ${m}`);
    moved += r.moves.length;
  }
  if (moved === 0) log("prepull-follow: every pre-puller is in step with its git pins");
  return 0;
}

// Run as a command only when this file IS argv[1]; imported (a test), it only exports.
// argv[1] may be missing or not a path at all, which is "not us".
export function invokedDirectly(argv1, self = fileURLToPath(import.meta.url)) {
  try {
    return realpathSync(argv1) === realpathSync(self);
  } catch {
    return false;
  }
}
// exitCode, not process.exit(): a premature exit would end an importing test run before its
// tests ran, and node --test reports that as a pass (found by the mutator).
if (invokedDirectly(process.argv[1])) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (e) {
    console.error(`prepull-follow: ${e.message}`);
    process.exitCode = 1;
  }
}
