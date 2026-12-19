// tools/repin-sha256.mjs moves a `*_SHA256` pin in step with the `*_VERSION` Renovate bumped.
//
// Renovate's regex manager rewrites `ARG GH_VERSION=` and nothing else, so every bump of a
// version+SHA pair failed `sha256sum -c` in the build and waited for a hand re-pin (cli/cli
// !66, herdr-core !64 on 2026-11-02). The renovate job installs this script and every image
// repo runs it as a postUpgradeTask after each update (tests/test_renovate_repin_sha256_is_allowed.py);
// it must re-pin exactly the pair that moved and leave everything else alone.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { main, DEP_NAME, downloadSha256, parseArgs } from "../../tools/repin-sha256.mjs";

const OLD = "0".repeat(64);
const DOCKERFILE = `ARG GO_VERSION=1.27
# renovate: datasource=go depName=google.golang.org/grpc extractVersion=^v(?<version>.+)$
ARG GRPC_VERSION=1.85.0
# renovate: datasource=github-releases depName=cli/cli extractVersion=^v(?<version>.+)$
ARG GH_VERSION=2.103.3
ARG GH_SHA256=${OLD}
# renovate: datasource=custom.herdr-core depName=herdr-core
ARG HERDR_CORE_VERSION=0.1.17
ARG HERDR_CORE_SHA256=${OLD}
RUN go get google.golang.org/grpc@v\${GRPC_VERSION}
RUN curl -fsSL "https://github.com/cli/cli/releases/download/v\${GH_VERSION}/gh_\${GH_VERSION}_linux_amd64.deb" -o /tmp/gh.deb && \\
    echo "\${GH_SHA256}  /tmp/gh.deb" | sha256sum -c -
RUN curl -fsSL "https://releases.herdr.dev/core/\${HERDR_CORE_VERSION}/herdr-core-linux-x86_64.tar.gz" -o /tmp/hc.tgz
`;

const GH_URL = "https://github.com/cli/cli/releases/download/v2.103.3/gh_2.103.3_linux_amd64.deb";
const CORE_URL = "https://releases.herdr.dev/core/0.1.17/herdr-core-linux-x86_64.tar.gz";
const sha = (s) => createHash("sha256").update(s).digest("hex");

async function run(dep, text = DOCKERFILE, bodies = { [GH_URL]: "gh", [CORE_URL]: "core" }) {
  const dir = mkdtempSync(join(tmpdir(), "repin-"));
  try {
    const path = join(dir, "Dockerfile");
    writeFileSync(path, text);
    const asked = [];
    const out = [];
    const rc = await main([dep, "--dockerfile", path], async (url) => (asked.push(url), sha(bodies[url])), (l) => out.push(l));
    return { rc, text: readFileSync(path, "utf-8"), asked, out: out.join("\n") };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const shaOf = (text, arg) => new RegExp(`^ARG ${arg}=(\\S+)$`, "m").exec(text)[1];

test("the bumped pair gets the hash of its new download", async () => {
  const r = await run("cli/cli");
  assert.equal(r.rc, 0);
  assert.deepEqual(r.asked, [GH_URL]);
  assert.equal(shaOf(r.text, "GH_SHA256"), sha("gh"));
  assert.match(r.out, new RegExp(`^repin-sha256: GH_SHA256=${sha("gh")} \\(${GH_URL.replace(/[.]/g, "\\.")}\\)$`));
});

test("only the named pair moves", async () => {
  const r = await run("cli/cli");
  assert.equal(shaOf(r.text, "HERDR_CORE_SHA256"), OLD);
  assert.equal(r.text.replace(shaOf(r.text, "GH_SHA256"), OLD), DOCKERFILE);
});

test("a pin with no sha is left alone without a download", async () => {
  const r = await run("google.golang.org/grpc");
  assert.deepEqual([r.rc, r.text, r.asked], [0, DOCKERFILE, []]);
  assert.equal(r.out, "repin-sha256: no GRPC_SHA256 next to GRPC_VERSION; nothing to do");
});

test("a dependency from another file is left alone", async () => {
  const r = await run("@earendil-works/pi-coding-agent");
  assert.deepEqual([r.rc, r.text, r.asked], [0, DOCKERFILE, []]);
  assert.equal(r.out, "repin-sha256: @earendil-works/pi-coding-agent is not pinned in the Dockerfile; nothing to do");
});

test("a maven or registry-port dep name is left alone, not refused", async () => {
  // horizon-ciphertrust's maven updates run the task too (`groupId:artifactId`).
  for (const dep of ["org.javassist:javassist", "registry.example:5000/team/image"]) {
    const r = await run(dep);
    assert.deepEqual([r.rc, r.text, r.asked], [0, DOCKERFILE, []], dep);
    assert.match(r.out, /nothing to do/);
  }
});

test("a shell-meaningful dep name is refused", async () => {
  for (const dep of ["node;id", "$(id)", "-h", "node\nid", "node\n"]) {
    await assert.rejects(run(dep), /refusing depName/, JSON.stringify(dep));
  }
});

test("a dep name is matched whole, not as a prefix", async () => {
  const r = await run("herdr");
  assert.deepEqual([r.rc, r.text, r.asked], [0, DOCKERFILE, []]);
});

test("a dep name is matched literally, not as a regex", async () => {
  const r = await run("cli.cli");
  assert.deepEqual([r.rc, r.text, r.asked], [0, DOCKERFILE, []]);
});

test("running twice gives the same file", async () => {
  const once = (await run("herdr-core")).text;
  const twice = (await run("herdr-core", once)).text;
  assert.equal(once, twice);
  assert.equal(shaOf(twice, "HERDR_CORE_SHA256"), sha("core"));
});

test("two different urls for one version refuse", async () => {
  const text = DOCKERFILE + 'RUN curl "https://mirror.example/gh/${GH_VERSION}.deb"\n';
  await assert.rejects(run("cli/cli", text), /GH_VERSION has 2 download URLs, need exactly 1/);
});

test("the same url twice is one url", async () => {
  const text = DOCKERFILE + `RUN echo "https://github.com/cli/cli/releases/download/v\${GH_VERSION}/gh_\${GH_VERSION}_linux_amd64.deb"\n`;
  const r = await run("cli/cli", text);
  assert.deepEqual(r.asked, [GH_URL]);
});

test("no url for a pinned sha refuses", async () => {
  const text = DOCKERFILE.replace("https://github.com/cli/cli/releases/download/v${GH_VERSION}/", "/vendor/");
  await assert.rejects(run("cli/cli", text), /GH_VERSION has 0 download URLs/);
});

test("a repo with no root Dockerfile has nothing to do", async () => {
  // mdapi/roundcube builds apache/Dockerfile; the task still runs on each of its updates.
  const dir = mkdtempSync(join(tmpdir(), "repin-"));
  try {
    const path = join(dir, "Dockerfile");
    const out = [];
    const rc = await main(["php", "--dockerfile", path], async () => assert.fail("no download"), (l) => out.push(l));
    assert.deepEqual([rc, existsSync(path), readdirSync(dir)], [0, false, []]);
    assert.equal(out.join(""), `repin-sha256: no ${path}; nothing to do`);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("a url naming an undeclared arg refuses", async () => {
  const text = DOCKERFILE.replace("_linux_amd64", "_linux_${ARCH}");
  await assert.rejects(run("cli/cli", text), /names \$\{ARCH\}, which has no ARG default/);
});

test("a url naming an inherited Object key is still undeclared", async () => {
  const text = DOCKERFILE.replace("_linux_amd64", "_linux_${constructor}");
  await assert.rejects(run("cli/cli", text), /names \$\{constructor\}/);
});

test("the dep-name charset is the allow-list's", () => {
  for (const ok of ["cli/cli", "@a/b", "org.x:y", "a_b-c.d"]) assert.ok(DEP_NAME.test(ok), ok);
  for (const bad of ["", "-h", ".x", "a b", "a;b", "a$b"]) assert.ok(!DEP_NAME.test(bad), bad);
});

test("argument parsing takes one dep and an optional dockerfile", () => {
  assert.deepEqual(parseArgs(["x"]), { dep: "x", dockerfile: "Dockerfile" });
  assert.deepEqual(parseArgs(["x", "--dockerfile", "d"]), { dep: "x", dockerfile: "d" });
  assert.throws(() => parseArgs([]), /usage/);
  assert.throws(() => parseArgs(["a", "b"]), /usage/);
  assert.throws(() => parseArgs(["a", "--dockerfile"]), /usage/);
});

test("the download hashes what the server sends and refuses an error status", async (t) => {
  const { createServer } = await import("node:http");
  const server = createServer((req, res) => {
    if (req.url === "/ok") {
      res.end(req.headers["user-agent"]);
    } else {
      res.statusCode = 404;
      res.end("nope");
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  assert.equal(await downloadSha256(`${base}/ok`), sha("repin-sha256 (Renovate postUpgradeTask)"));
  await assert.rejects(downloadSha256(`${base}/missing`), /HTTP 404/);
});
