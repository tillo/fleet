#!/usr/bin/env node
// repin-sha256 <depName>: re-pin the `*_SHA256` that belongs to a `*_VERSION` Renovate bumped.
//
// Renovate's `customManagers:dockerfileVersions` rewrites `ARG <P>_VERSION=` and nothing
// else, so a version+SHA pair (gh, node, herdr, herdr-core) failed `sha256sum -c` in the
// build until someone re-pinned it by hand. An image repo's renovate.json runs this as a
// postUpgradeTask on every update, after the version is written, in that repo's checkout.
// It lives HERE, not in the image repos: fleet's `renovate` job installs it at
// /tmp/renovate-tools/repin-sha256.mjs, the only path RENOVATE_ALLOWED_COMMANDS admits, so
// no updated repo can swap in its own code under the bot token (infra-ik4p.1):
//
//   * the `# renovate: ... depName=<dep>` line names the `ARG <P>_VERSION` below it;
//   * no root Dockerfile, or no `ARG <P>_SHA256` (a Go module, an npm package), means
//     nothing to do;
//   * otherwise the one download URL that expands `${<P>_VERSION}` is rendered from the
//     Dockerfile's ARG defaults, fetched, hashed, and the hash written to `<P>_SHA256`;
//   * a dependency the Dockerfile does not pin may be an OpenWrt package (mdapi/openwrt,
//     infra-b7n.15): the one `package/**/Makefile` whose PKG_SOURCE_URL is
//     `https://codeload.github.com/<dep>/...` gets the hash of that tarball, rendered from
//     the Makefile's own `VAR:=` lines, written to `PKG_HASH`.
//
// The hash is of what upstream serves at bump time: the same trust as the hand procedure
// it replaces (download, `sha256sum`). The pin still guards every later build.
// Refuses (exit != 0, Renovate marks the MR as an artifact failure) when the URL is not
// unique or names an ARG with no default, instead of guessing.
//
// Node, not Python: the Renovate 45 image ships node and no python3 (infra-3oz8v).
// Node stdlib only — the job runs it straight from the installed copy.

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The bot runs `node /tmp/renovate-tools/repin-sha256.mjs {{{depName}}}` through a shell,
// and RENOVATE_ALLOWED_COMMANDS admits exactly this charset after the script name.
export const DEP_NAME = /^[A-Za-z0-9@][A-Za-z0-9@._/:-]*$/;
const URL_STOP = "\\s\"'";

/** A refusal: the task must fail, not guess. */
export class Refusal extends Error {}

/** Nothing to re-pin for this dependency. */
export class Skip extends Error {}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function argDefaults(text) {
  return Object.fromEntries([...text.matchAll(/^ARG ([A-Za-z0-9_]+)=(\S+)$/gm)].map((m) => [m[1], m[2]]));
}

export function render(url, args) {
  return url.replace(/\$\{([A-Za-z0-9_]+)\}/g, (_, name) => {
    if (!Object.hasOwn(args, name)) throw new Refusal(`${url} names \${${name}}, which has no ARG default`);
    return args[name];
  });
}

export function plan(text, dep) {
  const m = new RegExp(`^# renovate: .*\\bdepName=${escapeRe(dep)}(?:\\s.*)?\\nARG ([A-Z0-9_]+)_VERSION=`, "m").exec(text);
  if (!m) throw new Skip(`${dep} is not pinned in the Dockerfile`);
  const prefix = m[1];
  const shaArg = `${prefix}_SHA256`;
  if (!new RegExp(`^ARG ${shaArg}=`, "m").test(text)) throw new Skip(`no ${shaArg} next to ${prefix}_VERSION`);
  const pattern = new RegExp(`https://[^${URL_STOP}]*\\$\\{${prefix}_VERSION\\}[^${URL_STOP}]*`, "g");
  const urls = [...new Set([...text.matchAll(pattern)].map((u) => u[0]))].sort();
  if (urls.length !== 1) {
    throw new Refusal(`${prefix}_VERSION has ${urls.length} download URLs, need exactly 1: ${JSON.stringify(urls)}`);
  }
  return { shaArg, url: render(urls[0], argDefaults(text)) };
}

export function readDockerfile(path) {
  // A repo that builds from a subdirectory (mdapi/roundcube: apache/Dockerfile) has no
  // root Dockerfile, so it has no pair this task could re-pin.
  if (!existsSync(path) || !statSync(path).isFile()) throw new Skip(`no ${path}`);
  return readFileSync(path, "utf-8");
}

export function repinned(text, shaArg, digest) {
  return text.replace(new RegExp(`^ARG ${shaArg}=\\S+$`, "gm"), `ARG ${shaArg}=${digest}`);
}

// OpenWrt package Makefiles: `VAR:=value` definitions, `$(VAR)` references.
export function makeVars(text) {
  return Object.fromEntries([...text.matchAll(/^([A-Za-z0-9_]+):=(.*)$/gm)].map((m) => [m[1], m[2].trim()]));
}

export function renderMake(url, vars) {
  return url.replace(/\$\(([A-Za-z0-9_]+)\)/g, (_, name) => {
    if (!Object.hasOwn(vars, name)) throw new Refusal(`${url} names $(${name}), which the Makefile does not define`);
    return renderMake(vars[name], vars);
  });
}

function makefilesUnder(dir) {
  if (!existsSync(dir) || !statSync(dir).isDirectory()) return [];
  return readdirSync(dir, { recursive: true })
    .filter((rel) => rel === "Makefile" || rel.endsWith("/Makefile"))
    .map((rel) => join(dir, rel))
    .sort();
}

export function planMakefile(packageDir, dep) {
  const source = new RegExp(`^PKG_SOURCE_URL:=(https://codeload\\.github\\.com/${escapeRe(dep)}/\\S*)$`, "m");
  const hits = makefilesUnder(packageDir)
    .map((path) => ({ path, text: readFileSync(path, "utf-8") }))
    .filter((f) => source.test(f.text));
  if (hits.length === 0) throw new Skip(`${dep} is not pinned in the Dockerfile or a package Makefile`);
  if (hits.length > 1) {
    throw new Refusal(`${dep} is pinned by ${hits.length} package Makefiles, need exactly 1: ${JSON.stringify(hits.map((h) => h.path))}`);
  }
  const { path, text } = hits[0];
  if (!/^PKG_HASH:=/m.test(text)) throw new Skip(`no PKG_HASH in ${path}`);
  // OpenWrt appends the file name to a URL ending in `?`; the tarball is the URL without it.
  const url = renderMake(source.exec(text)[1], makeVars(text)).replace(/\?$/, "");
  return { path, text, url };
}

export function repinnedMakefile(text, digest) {
  return text.replace(/^PKG_HASH:=\S*$/gm, `PKG_HASH:=${digest}`);
}

export async function downloadSha256(url) {
  // releases.herdr.dev answers a library's default agent with 403.
  const resp = await fetch(url, {
    headers: { "User-Agent": "repin-sha256 (Renovate postUpgradeTask)" },
    signal: AbortSignal.timeout(300_000),
  });
  if (!resp.ok) throw new Refusal(`GET ${url} answered HTTP ${resp.status}`);
  const digest = createHash("sha256");
  for await (const chunk of resp.body) digest.update(chunk);
  return digest.digest("hex");
}

export function parseArgs(argv) {
  let dockerfile = "Dockerfile";
  const rest = [];
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--dockerfile" && i + 1 < argv.length) dockerfile = argv[++i];
    else rest.push(argv[i]);
  }
  if (rest.length !== 1) throw new Refusal("usage: repin-sha256 <depName> [--dockerfile PATH]");
  return { dep: rest[0], dockerfile };
}

export async function main(argv, fetchSha = downloadSha256, log = console.log) {
  const a = parseArgs(argv);
  if (!DEP_NAME.test(a.dep)) throw new Refusal(`refusing depName ${JSON.stringify(a.dep)}`);
  let text, p;
  try {
    text = readDockerfile(a.dockerfile);
    p = plan(text, a.dep);
  } catch (e) {
    if (!(e instanceof Skip)) throw e;
    return repinMakefile(a, fetchSha, log, e);
  }
  const digest = await fetchSha(p.url);
  writeFileSync(a.dockerfile, repinned(text, p.shaArg, digest), "utf-8");
  log(`repin-sha256: ${p.shaArg}=${digest} (${p.url})`);
  return 0;
}

// The OpenWrt fallback: package/ sits beside the (usually absent) root Dockerfile.
async function repinMakefile(a, fetchSha, log, dockerSkip) {
  const root = dirname(a.dockerfile);
  let m;
  try {
    m = planMakefile(join(root, "package"), a.dep);
  } catch (e) {
    if (!(e instanceof Skip)) throw e;
    // A repo with no package/ tree keeps the Dockerfile's reason (roundcube: no Dockerfile).
    log(`repin-sha256: ${existsSync(join(root, "package")) ? e.message : dockerSkip.message}; nothing to do`);
    return 0;
  }
  const digest = await fetchSha(m.url);
  writeFileSync(m.path, repinnedMakefile(m.text, digest), "utf-8");
  log(`repin-sha256: ${relative(root, m.path)} PKG_HASH=${digest} (${m.url})`);
  return 0;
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
  main(process.argv.slice(2)).then(
    (rc) => process.exit(rc),
    (e) => {
      console.error(`repin-sha256: ${e.message}`);
      process.exit(1);
    },
  );
}
