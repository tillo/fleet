// tools/vendor-gitlab-chart.mjs: re-vendor the GitLab chart and move the pin with it.
// The archive is untrusted upstream content: anything but plain files and directories
// under plain relative paths refuses the whole run.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";

import {
  main, parseArgs, rewritePin, safePath, tarEntries, trimDependencies, depField, Refusal,
} from "../../tools/vendor-gitlab-chart.mjs";

const VERSION = "10.5.4";

// --- a minimal tar writer, so every case is built from bytes the test controls -------
function header(name, { type = "0", size = 0, mode = 0o644, prefix = "" } = {}) {
  const h = Buffer.alloc(512);
  h.write(name, 0, 100, "utf-8");
  h.write(mode.toString(8).padStart(7, "0") + "\0", 100);
  h.write(size.toString(8).padStart(11, "0") + "\0", 124);
  h.write("        ", 148);
  h.write(type, 156);
  h.write("ustar\0", 257);
  h.write("00", 263);
  h.write(prefix, 345, 155, "utf-8");
  let sum = 0;
  for (const b of h) sum += b;
  h.write(sum.toString(8).padStart(6, "0") + "\0 ", 148);
  return h;
}
const pad = (b) => Buffer.concat([b, Buffer.alloc((512 - (b.length % 512)) % 512)]);

function tar(members) {
  const parts = [];
  for (const m of members) {
    const data = Buffer.from(m.data ?? "");
    if (m.pax) {
      const rec = (s) => { let n = s.length + 3; while (`${n} ${s}\n`.length !== n) n++; return `${n} ${s}\n`; };
      const body = Buffer.from(rec(`path=${m.pax}`));
      parts.push(header("PaxHeader", { type: "x", size: body.length }), pad(body));
    }
    if (m.gnuLong !== undefined) {
      const body = Buffer.from(`${m.gnuLong}\0`);
      parts.push(header("././@LongLink", { type: "L", size: body.length }), pad(body));
    }
    parts.push(header(m.name, { type: m.type ?? "0", size: data.length, mode: m.mode, prefix: m.prefix }), pad(data));
  }
  parts.push(Buffer.alloc(1024));
  return Buffer.concat(parts);
}

const CHART_YAML = `apiVersion: v2
name: gitlab
version: ${VERSION}
dependencies:
- name: gitlab
  version: "*.*.*"
- name: nginx-ingress
  version: "*.*.*"
  condition: nginx-ingress.enabled
annotations:
  x: y
`;

const CHART_FILES = {
  "gitlab/Chart.yaml": CHART_YAML,
  "gitlab/Chart.lock": "dependencies: []\n",
  "gitlab/values.yaml": "{}\n",
  "gitlab/CLAUDE.md": "upstream agent instructions\n",
  "gitlab/CHANGELOG.md": "x\n",
  "gitlab/.github/workflows/x.yml": "x\n",
  "gitlab/charts/gitlab/Chart.yaml": "name: gitlab\n",
  "gitlab/charts/gitlab/AGENTS.md": "x\n",
  "gitlab/charts/nginx-ingress/Chart.yaml": "name: nginx-ingress\n",
};

function chartTgz(dir, files = CHART_FILES, extra = []) {
  const members = Object.entries(files).map(([name, data]) => ({ name, data }));
  const path = join(dir, `gitlab-${VERSION}.tgz`);
  writeFileSync(path, gzipSync(tar([...members, ...extra])));
  return path;
}

function checkout(dir, fleetYaml = "helm:\n  version: 10.5.1\n") {
  const repo = join(dir, "checkout");
  mkdirSync(join(repo, "gitlab"), { recursive: true });
  writeFileSync(join(repo, "gitlab", "fleet.yaml"), fleetYaml);
  return repo;
}

function inTmp(fn) {
  return async (t) => {
    const dir = mkdtempSync(join(tmpdir(), "vendor-test-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    return fn(dir);
  };
}

const quiet = () => {};
const tree = (root, rel = "") => readdirSync(join(root, rel), { withFileTypes: true }).flatMap((d) => {
  const r = rel ? `${rel}/${d.name}` : d.name;
  return d.isDirectory() ? [`${r}/`, ...tree(root, r)] : [r];
}).sort();

test("it vendors the trimmed, stripped tree and moves the pin with it", inTmp((dir) => {
  const repo = checkout(dir);
  const tgz = chartTgz(dir);
  const out = [];
  assert.equal(main(["--from-tgz", tgz, VERSION], { cwd: repo, log: (l) => out.push(l) }), 0);

  const dest = join(repo, "gitlab", "charts", "gitlab");
  assert.deepEqual(tree(dest), ["Chart.yaml", "charts/", "charts/gitlab/", "charts/gitlab/Chart.yaml", "values.yaml"]);
  assert.equal(readFileSync(join(dest, "Chart.yaml"), "utf-8"),
    `apiVersion: v2\nname: gitlab\nversion: ${VERSION}\ndependencies:\n- name: gitlab\n  version: "*.*.*"\nannotations:\n  x: y\n`);
  assert.equal(readFileSync(join(repo, "gitlab", "fleet.yaml"), "utf-8"), `helm:\n  version: ${VERSION}\n`);
  const sha = createHash("sha256").update(readFileSync(tgz)).digest("hex");
  const marker = readFileSync(join(repo, "gitlab", "charts", ".vendored"), "utf-8");
  assert.match(marker, new RegExp(`^chart: gitlab/gitlab\nversion: ${VERSION}\nsource: https://charts.gitlab.io/\nsha256: ${sha}\n$`, "m"));
  assert.equal(out[0], `vendored gitlab/gitlab ${VERSION} -> gitlab/charts/gitlab`);
  assert.ok(out.includes("  dependencies dropped from Chart.yaml: nginx-ingress"));
  assert.ok(out.includes("  subcharts dropped: nginx-ingress"));
  assert.ok(out.includes("  files stripped: 5 (.github/, CHANGELOG.md, CLAUDE.md, charts/gitlab/AGENTS.md ...)"), out.join("\n"));
  assert.ok(out.includes(`  gitlab/fleet.yaml helm.version: 10.5.1 -> ${VERSION}`));
}));

test("running it twice ends in the same tree and says the pin is unchanged", inTmp((dir) => {
  const repo = checkout(dir);
  const tgz = chartTgz(dir);
  main(["--from-tgz", tgz, VERSION], { cwd: repo, log: quiet });
  writeFileSync(join(repo, "gitlab", "charts", "gitlab", "stale.yaml"), "left over\n");
  const out = [];
  main(["--from-tgz", tgz, VERSION], { cwd: repo, log: (l) => out.push(l) });
  assert.ok(!existsSync(join(repo, "gitlab", "charts", "gitlab", "stale.yaml")), "a re-vendor starts from scratch");
  assert.ok(out.includes(`  gitlab/fleet.yaml helm.version: ${VERSION} -> ${VERSION} (unchanged)`));
}));

test("it pulls through the injected fetcher when no archive is given", inTmp((dir) => {
  const repo = checkout(dir);
  const asked = [];
  main([VERSION], { cwd: repo, log: quiet, fetchChart: (v, work) => (asked.push(v), chartTgz(work)) });
  assert.deepEqual(asked, [VERSION]);
}));

test("it refuses a cwd that is not a fleet checkout, and writes nothing there", inTmp((dir) => {
  const elsewhere = join(dir, "elsewhere");
  mkdirSync(elsewhere);
  assert.throws(() => main(["--from-tgz", chartTgz(dir), VERSION], { cwd: elsewhere, log: quiet }), /no gitlab\/fleet\.yaml under/);
  assert.deepEqual(readdirSync(elsewhere), []);
}));

test("it refuses an archive of another version, and leaves the checkout untouched", inTmp((dir) => {
  const repo = checkout(dir);
  assert.throws(() => main(["--from-tgz", chartTgz(dir), "10.5.5"], { cwd: repo, log: quiet }), /archive is 10\.5\.4 but version argument is 10\.5\.5/);
  assert.deepEqual(tree(repo), ["gitlab/", "gitlab/fleet.yaml"]);
}));

test("it refuses an archive with no gitlab/ directory or a missing file", inTmp((dir) => {
  const repo = checkout(dir);
  const other = chartTgz(dir, { "other/Chart.yaml": "version: 1\n" });
  assert.throws(() => main(["--from-tgz", other, VERSION], { cwd: repo, log: quiet }), /does not contain a gitlab\/ directory/);
  assert.throws(() => main(["--from-tgz", join(dir, "nope.tgz"), VERSION], { cwd: repo, log: quiet }), /no chart archive at/);
}));

test("an ambiguous or missing pin refuses before the tree is touched", inTmp((dir) => {
  for (const fleetYaml of ["helm:\n  version: 10.5.1\n  version: 10.5.2\n", "helm:\n  version: latest\n"]) {
    const repo = checkout(join(dir, String(fleetYaml.length)), fleetYaml);
    assert.throws(() => main(["--from-tgz", chartTgz(dir), VERSION], { cwd: repo, log: quiet }), /refusing to guess/);
    assert.ok(!existsSync(join(repo, "gitlab", "charts")));
  }
}));

test("hostile archive members refuse the whole archive", inTmp((dir) => {
  const hostile = [
    { name: "gitlab/link", type: "2" },
    { name: "gitlab/hard", type: "1" },
    { name: "gitlab/dev", type: "3" },
    { name: "/etc/passwd" },
    { name: "gitlab/../../escape" },
    { name: "x", pax: "gitlab/../../escape" },
    { name: "x", gnuLong: "../escape" },
  ];
  for (const m of hostile) {
    const repo = checkout(join(dir, `c${hostile.indexOf(m)}`));
    const tgz = chartTgz(join(repo, ".."), CHART_FILES, [m]);
    assert.throws(() => main(["--from-tgz", tgz, VERSION], { cwd: repo, log: quiet }), Refusal, JSON.stringify(m));
    assert.ok(!existsSync(join(repo, "gitlab", "charts")), JSON.stringify(m));
  }
}));

test("tar: long names via pax, GNU and the ustar prefix; modes keep exec, lose group write", () => {
  const entries = tarEntries(tar([
    { name: "short", pax: "gitlab/a/very/long/pax/name.yaml", data: "p" },
    { name: "short", gnuLong: "gitlab/gnu/long.yaml", data: "g" },
    { name: "name.yaml", prefix: "gitlab/prefixed", data: "u" },
    { name: "./gitlab/dir/", type: "5" },
    { name: "gitlab/run.sh", mode: 0o6777, data: "#!" },
  ]));
  assert.deepEqual(entries.map((e) => [e.path, e.type, e.data.toString()]), [
    ["gitlab/a/very/long/pax/name.yaml", "file", "p"],
    ["gitlab/gnu/long.yaml", "file", "g"],
    ["gitlab/prefixed/name.yaml", "file", "u"],
    ["gitlab/dir", "dir", ""],
    ["gitlab/run.sh", "file", "#!"],
  ]);
}, );

test("extracted file modes drop setuid and group/other write", inTmp((dir) => {
  const repo = checkout(dir);
  const tgz = chartTgz(dir, CHART_FILES, [{ name: "gitlab/run.sh", mode: 0o6777, data: "#!" }, { name: "gitlab/ro", mode: 0o400 }]);
  main(["--from-tgz", tgz, VERSION], { cwd: repo, log: quiet });
  assert.equal(statSync(join(repo, "gitlab", "charts", "gitlab", "run.sh")).mode & 0o7777, 0o755);
  assert.equal(statSync(join(repo, "gitlab", "charts", "gitlab", "ro")).mode & 0o7777, 0o600);
}));

test("tar: a base-256 or garbage size field refuses", () => {
  const h = header("gitlab/x");
  h[124] = 0x80;
  assert.throws(() => tarEntries(Buffer.concat([h, Buffer.alloc(1024)])), /base-256/);
  const g = header("gitlab/x");
  g.write("zz", 124);
  assert.throws(() => tarEntries(Buffer.concat([g, Buffer.alloc(1024)])), /bad octal/);
});

test("safePath keeps plain relative paths only", () => {
  assert.equal(safePath("./a/b/"), "a/b");
  for (const bad of ["", "/a", "a/../b", "a//b", "a/./b", ".."]) assert.throws(() => safePath(bad), Refusal, bad);
});

test("trimDependencies keeps the kept subcharts and everything outside the block byte-identical", () => {
  const [text, kept, dropped] = trimDependencies(`a: 1\ndependencies:\n- name: registry\n  x: 1\n- condition: c\n  name: prometheus\n\n- name: gitlab-runner\nz: 2\n`);
  assert.equal(text, `a: 1\ndependencies:\n- name: registry\n  x: 1\n- name: gitlab-runner\nz: 2\n`);
  assert.deepEqual([kept, dropped], [["registry", "gitlab-runner"], ["prometheus"]]);
  const [atEnd] = trimDependencies(`dependencies:\n- name: openbao\n- name: gitlab`);
  assert.deepEqual(trimDependencies("dependencies:\nz: 2\n"), ["dependencies:\nz: 2\n", [], []]);
  assert.equal(atEnd, "dependencies:\n- name: gitlab");
  assert.throws(() => trimDependencies("a: 1\n"), /no top-level dependencies/);
  assert.throws(() => trimDependencies("dependencies:\n- version: 1\n"), /unparsable dependency entry/);
});

test("depField reads the first match, list marker or not", () => {
  assert.equal(depField(["- name: a", "  name: b"], "name"), "a");
  assert.equal(depField(["- version: 1", "  name: b"], "name"), "b");
  assert.equal(depField(["- version: 1"], "name"), null);
  assert.equal(depField(["- xname: a"], "name"), null);
});

test("rewritePin moves exactly the two-space helm pin", () => {
  assert.deepEqual(rewritePin("helm:\n  version: 1.2.3\n# version: 9.9.9\n", "1.2.4"), ["helm:\n  version: 1.2.4\n# version: 9.9.9\n", "1.2.3"]);
  assert.throws(() => rewritePin("    version: 1.2.3\n", "1.2.4"), /found 0/);
});

test("arguments: one X.Y.Z, optional --from-tgz; anything else refuses", () => {
  assert.deepEqual(parseArgs(["1.2.3"]), { version: "1.2.3", fromTgz: undefined });
  assert.deepEqual(parseArgs(["--from-tgz", "f", "1.2.3"]), { version: "1.2.3", fromTgz: "f" });
  assert.throws(() => parseArgs(["1.2.3", "--from-tgz"]), /usage/);
  for (const bad of [[], ["1.2"], ["1.2.3", "4.5.6"], ["a", "b", "1.2.3"], ["v1.2.3"], ["1.2.3\n"]]) assert.throws(() => parseArgs(bad), /usage/, JSON.stringify(bad));
});

test("tar: a pax global record and a pax record without a path change nothing; a NUL type is a file", () => {
  const g = Buffer.from("20 comment=hello\n");
  const legacy = header("gitlab/legacy", { size: 1 });
  legacy[156] = 0;
  const buf = Buffer.concat([
    header("pax_global_header", { type: "g", size: g.length }), pad(g),
    header("PaxHeader", { type: "x", size: g.length }), pad(g),
    header("gitlab/plain", { size: 1 }), pad(Buffer.from("p")),
    legacy, pad(Buffer.from("l")),
    Buffer.alloc(1024),
  ]);
  assert.deepEqual(tarEntries(buf).map((e) => [e.path, e.type]), [["gitlab/plain", "file"], ["gitlab/legacy", "file"]]);
});

test("without --from-tgz it runs `helm pull` against the upstream repo", inTmp((dir) => {
  const repo = checkout(dir);
  const bin = join(dir, "bin");
  mkdirSync(bin);
  const src = chartTgz(dir);
  const argsLog = join(dir, "helm-args");
  writeFileSync(join(bin, "helm"), `#!/bin/sh\nprintf '%s\\n' "$@" > '${argsLog}'\n` +
    `while [ "$1" != --destination ]; do shift; done\ncp '${src}' "$2/gitlab-${VERSION}.tgz"\n` +
    `echo sig > "$2/gitlab-${VERSION}.tgz.prov"\n`, { mode: 0o755 });
  const path = process.env.PATH;
  process.env.PATH = `${bin}:${path}`;
  try {
    main([VERSION], { cwd: repo, log: quiet });
  } finally {
    process.env.PATH = path;
  }
  const args = readFileSync(argsLog, "utf-8").trim().split("\n");
  assert.deepEqual(args.slice(0, 6), ["pull", "gitlab", "--repo", "https://charts.gitlab.io/", "--version", VERSION]);
  assert.equal(readFileSync(join(repo, "gitlab", "fleet.yaml"), "utf-8"), `helm:\n  version: ${VERSION}\n`);
}));

test("a `helm pull` that leaves no archive refuses", inTmp((dir) => {
  const repo = checkout(dir);
  const bin = join(dir, "bin");
  mkdirSync(bin);
  writeFileSync(join(bin, "helm"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
  const path = process.env.PATH;
  process.env.PATH = `${bin}:${path}`;
  try {
    assert.throws(() => main([VERSION], { cwd: repo, log: quiet }), /expected exactly one pulled tgz, found \[\]/);
  } finally {
    process.env.PATH = path;
  }
}));

test("an empty --from-tgz is a missing archive, never a pull", inTmp((dir) => {
  const repo = checkout(dir);
  assert.throws(() => main(["--from-tgz", "", VERSION], { cwd: repo, log: quiet, fetchChart: () => assert.fail("pulled") }), /no chart archive at $/);
}));

test("an archive whose Chart.yaml has no version refuses", inTmp((dir) => {
  const repo = checkout(dir);
  const tgz = chartTgz(dir, { ...CHART_FILES, "gitlab/Chart.yaml": "name: gitlab\n" });
  assert.throws(() => main(["--from-tgz", tgz, VERSION], { cwd: repo, log: quiet }), /archive is undefined but version argument is 10\.5\.4/);
}));

test("directory members are created whole, junk inside junk directories goes with them, four strips print no ellipsis", inTmp((dir) => {
  const repo = checkout(dir);
  const files = { ...CHART_FILES };
  delete files["gitlab/CHANGELOG.md"];
  delete files["gitlab/Chart.lock"];
  delete files["gitlab/.github/workflows/x.yml"];
  files["gitlab/.github/CONTRIBUTING.md"] = "x\n";
  const tgz = chartTgz(dir, files, [{ name: "gitlab/templates/deep/er/", type: "5" }]);
  const out = [];
  main(["--from-tgz", tgz, VERSION], { cwd: repo, log: (l) => out.push(l) });
  assert.ok(statSync(join(repo, "gitlab", "charts", "gitlab", "templates", "deep", "er")).isDirectory());
  assert.ok(out.includes("  files stripped: 4 (.github/, .github/CONTRIBUTING.md, CLAUDE.md, charts/gitlab/AGENTS.md)"), out.join("\n"));
}));

test("tar: an empty mode field is mode 0, an empty GNU long name refuses", () => {
  const h = header("gitlab/m", { size: 0 });
  h.fill(0, 100, 108);
  assert.equal(tarEntries(Buffer.concat([h, Buffer.alloc(1024)]))[0].mode, 0);
  assert.throws(() => tarEntries(tar([{ name: "gitlab/ok", gnuLong: "" }])), /refusing member path ""/);
});
