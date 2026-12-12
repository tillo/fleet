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
// It lives HERE and the renovate job installs it at /tmp/renovate-tools/prepull-follow.mjs,
// the only path RENOVATE_ALLOWED_COMMANDS admits for it (infra-ik4p.1 pattern).
// Node, not Python: the Renovate 45 image ships node and no python3 (infra-3oz8v).

import { readdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const PREPULL_DIR = "jump/seat-prepull";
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

/** {text, moves}: `text` with every lagging digest replaced by its single git pin. */
export function followed(text, pins) {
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
  let moved = 0;
  for (const [rel, text] of prepull) {
    const r = followed(text, pins);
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
