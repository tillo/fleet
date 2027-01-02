#!/usr/bin/env python3
"""
Fleet manifest lint — catches classes of foot-gun that have caused real
outages on this cluster, among them:

  (B) comparePatches strips image on containers/0 but the Deployment has
      additional containers whose image is also changed live (sidecars).
      Caused persistent Fleet drift on tv/sftpgo.

Exit code is non-zero if any check fails. Run locally or wire into CI.
"""

import sys, pathlib, re, json

try:
    import yaml
except ImportError:
    sys.stderr.write("ERROR: PyYAML required. pip install pyyaml\n")
    sys.exit(2)

REPO = pathlib.Path(__file__).resolve().parent
errors: list[str] = []
warnings: list[str] = []

# The YAML trap checks live in tools/ci with their tests, next to the other CI
# gates; tools/ci is not a package, so the directory goes on the path.
sys.path.insert(0, str(REPO / "tools" / "ci"))
import yaml_traps  # noqa: E402
import max_history  # noqa: E402


# ---------------------------------------------------------------------------
# Vendored upstream trees — not estate manifests
#
# A directory holding a `.vendored` marker file is a VENDORED UPSTREAM CHART, whose
# whole subtree is upstream content rather than something this repo authors.
# gitlab/charts/ is the first (infra-h0xb: 209 files of Helm templates and chart
# metadata, the GitLab chart trimmed to the subcharts this estate renders).
#
# Without this, every one of its YAML files is linted as a manifest. That produced
# 392 "YAML parse error" warnings that are nothing but Go template syntax — noise
# that buries the warnings that matter — and check (F) would demand a fleet.yaml
# for any nested bundle marker upstream happens to ship.
#
# ⛔ The marker is the ONLY source of truth, so vendoring a second chart needs no
# code change here. tools/vendor-gitlab-chart.mjs writes it; the new test file
# tests/test_gitlab_vendored_chart.py proves the exclusion actually took effect.
# ---------------------------------------------------------------------------
VENDORED_MARKER = ".vendored"


def vendored_dirs() -> tuple[str, ...]:
    """Repo-relative directories carrying a `.vendored` marker.

    The dot-part filter mirrors all_yaml_files(): it drops .git and any nested
    agent worktree under .claude/worktrees/, which is a second full copy of every
    bundle and would otherwise be linted twice.
    """
    return tuple(sorted(
        p.parent.relative_to(REPO).as_posix()
        for p in REPO.rglob(VENDORED_MARKER)
        if not any(part.startswith(".") for part in p.relative_to(REPO).parts[:-1])
    ))


VENDORED_DIRS = vendored_dirs()


def is_vendored(rel: str) -> bool:
    return any(rel == d or rel.startswith(d + "/") for d in VENDORED_DIRS)


def all_yaml_files() -> list[pathlib.Path]:
    return [
        p for p in REPO.rglob("*.y*ml")
        if not any(part.startswith(".") for part in p.relative_to(REPO).parts)
        and not is_vendored(p.relative_to(REPO).as_posix())
    ]


def load_docs(path: pathlib.Path):
    try:
        return list(yaml.safe_load_all(path.read_text()))
    except yaml.YAMLError as e:
        warnings.append(f"{path.relative_to(REPO)}: YAML parse error: {e}")
        return []


# ---------------------------------------------------------------------------
# Check B — comparePatches stripping containers/0/image while the
# Deployment has additional containers
# ---------------------------------------------------------------------------
# Find every fleet.yaml that strips `/spec/template/spec/containers/0/image`,
# then look at sibling files (same directory and below) for the named
# Deployment. If that Deployment has >1 container, warn — the additional
# containers may also have their image changed live and need their own op:remove.

def find_deployment(start: pathlib.Path, name: str, namespace: str | None):
    """Search start dir + subdirs for a Deployment with matching name."""
    for cand in start.rglob("*.y*ml"):
        if cand.name in ("fleet.yaml", "fleet.yml"):
            continue
        for doc in load_docs(cand):
            if not isinstance(doc, dict):
                continue
            if doc.get("kind") != "Deployment":
                continue
            md = doc.get("metadata", {})
            if md.get("name") != name:
                continue
            if namespace and md.get("namespace") and md["namespace"] != namespace:
                continue
            return cand, doc
    return None, None


for fleet_yaml in REPO.rglob("fleet.y*ml"):
    if is_vendored(fleet_yaml.parent.relative_to(REPO).as_posix()):
        continue                     # upstream content inside a vendored chart
    docs = load_docs(fleet_yaml)
    if not docs:
        continue
    root = docs[0] if isinstance(docs[0], dict) else {}
    patches = (root.get("diff") or {}).get("comparePatches") or []
    for patch in patches:
        if not isinstance(patch, dict):
            continue
        if patch.get("kind") != "Deployment":
            continue
        ops = patch.get("operations") or []
        # collect every "op:remove" on /spec/template/spec/containers/N/image
        stripped_idxs = set()
        for op in ops:
            if not isinstance(op, dict):
                continue
            if op.get("op") != "remove":
                continue
            m = re.fullmatch(
                r"/spec/template/spec/containers/(\d+)/image", op.get("path", "")
            )
            if m:
                stripped_idxs.add(int(m.group(1)))
        if not stripped_idxs:
            continue
        cand, dep = find_deployment(
            fleet_yaml.parent, patch.get("name", ""), patch.get("namespace")
        )
        if not dep:
            continue
        containers = (
            dep.get("spec", {})
            .get("template", {})
            .get("spec", {})
            .get("containers", [])
        )
        all_idxs = set(range(len(containers)))
        missing = sorted(all_idxs - stripped_idxs)
        if missing:
            missing_names = [containers[i].get("name", f"#{i}") for i in missing]
            errors.append(
                f"[COMPAREPATCH-MULTI-CONTAINER] {fleet_yaml.relative_to(REPO)}: "
                f"comparePatch for Deployment/{patch['name']} strips image on "
                f"containers{sorted(stripped_idxs)} but the Deployment "
                f"({cand.relative_to(REPO)}) has {len(containers)} containers; "
                f"missing: {missing_names}. "
                "If any of those containers' images change live, this bundle will "
                "stay Modified (sftpgo-auth drift 2026-05-16)."
            )


# ---------------------------------------------------------------------------
# Check C — image-policy 2-lane convention (postmortem A2 / image-policy P4)
# ---------------------------------------------------------------------------
# Static port of ~/studies/imagepolicy-study/image-policy-lint.py (that one is kubectl-
# based). This runs in fleet CI with no cluster access, so it can only see RAW
# Deployment/StatefulSet/DaemonSet manifests in this repo — NOT workloads whose
# imagePullPolicy lives in Helm values (longhorn, democratic-csi, any chart).
# Audit those with the kubectl lint.
#
# Lanes (locked 2026-06-11, ~/studies/imagepolicy-study/PROPOSAL.md):
#   Lane A (apps):               floating tag + @sha256 digest + IfNotPresent
#   Lane B (bootstrap-critical): pinned tag  + IfNotPresent
# ⭐ Both lanes are Renovate-driven since 2026-10-02. A bare `:latest` cannot pin
# a version: a pod restart moves the workload to whatever the tag then points
# at. Renovate's pinDigests writes a
# @sha256 beside the tag, and THAT digest is what pins the ref now — so `Always` is
# no longer what Lane A wants, it is the defect this check warns about below
# (re-pulls a fixed digest on every start, and cannot boot when the registry is
# down). tag_class() returns "digest" the moment @sha256 appears, before it ever
# looks at the tag, so a Lane-A ref is scored as pinned here; only the pull policy
# is left to decide, which is exactly what the two warnings below test.
# Bad combos: floating+IfNotPresent (never updates) and pinned+Always (re-pulls a
# fixed tag every start; can't boot when the registry itself is down — the
# 2026-06-06 deadlock). Bootstrap-critical MUST be Lane B => hard error. App-tier
# drift is report-only (warning) until the P3 rollout lands; promote to error after.
# Omitted imagePullPolicy is scored at the k8s default (floating->Always,
# pinned->IfNotPresent), so manifests that simply leave it out are NOT flagged.

C_FLOATING = re.compile(r"^(latest|stable|edge|main|master|develop|dev|nightly|"
                        r"rolling|full|alpine|[0-9]+-alpine)$")
C_PINNED = re.compile(r"^v?[0-9]+([._-].*)?$|^[0-9]{8}")
C_CRIT_IMG = ("technitium/dns-server", "project-zot/zot", "longhornio/",
              "democratic-csi", "/mdapi/nameserver", "/mdapi/unbound", "dxflrs/garage")
C_CRIT_NAME = {"technitium-primary", "technitium-secondary", "nameserver",
               "unbound", "zot", "garage"}
C_WORKLOAD_KINDS = {"Deployment", "StatefulSet", "DaemonSet"}


def c_tag_class(image: str) -> str:
    image = str(image)
    if "@sha256:" in image:
        return "digest"
    last = image.rsplit("/", 1)[-1]
    if ":" not in last:
        return "floating"            # no tag => :latest
    tag = image.rsplit(":", 1)[-1]
    if C_FLOATING.match(tag):
        return "floating"
    if C_PINNED.match(tag):
        return "pinned"
    return "other"


for path in all_yaml_files():
    for doc in load_docs(path):
        if not isinstance(doc, dict) or doc.get("kind") not in C_WORKLOAD_KINDS:
            continue
        md = doc.get("metadata", {}) or {}
        name = md.get("name", "?")
        spec = (((doc.get("spec") or {}).get("template") or {}).get("spec") or {})
        for c in spec.get("containers", []) or []:
            if not isinstance(c, dict):
                continue
            img = c.get("image")
            if not img or "${" in str(img) or "{{" in str(img):
                continue                       # templated/var image, can't classify
            pol = c.get("imagePullPolicy", "")
            cls = c_tag_class(img)
            # effective policy: score omitted pullPolicy at the k8s default
            eff = pol or ("IfNotPresent" if cls in ("pinned", "digest") else "Always")
            laneB = cls in ("pinned", "digest") and eff == "IfNotPresent"
            crit = name in C_CRIT_NAME or any(s in str(img) for s in C_CRIT_IMG)
            where = f"{path.relative_to(REPO)}: {name}/{c.get('name', '?')}"
            if crit:
                if not laneB:
                    errors.append(
                        f"[IMG-LANE-CRITICAL] {where}: bootstrap-critical workload "
                        f"must be Lane B (pinned tag + IfNotPresent); got "
                        f"{cls}+{eff}: {img}. A cold cluster can't pull this when "
                        "the registry is down."
                    )
            elif cls == "floating" and eff == "IfNotPresent":
                warnings.append(
                    f"[IMG-LANE] {where}: floating tag + IfNotPresent never updates "
                    f"(add a @sha256 digest — Lane A — or pin the tag — Lane B): {img}"
                )
            elif cls in ("pinned", "digest") and eff == "Always":
                warnings.append(
                    f"[IMG-LANE] {where}: pinned tag + Always re-pulls a fixed tag "
                    f"every start and can't boot if the registry is down "
                    f"(-> IfNotPresent): {img}"
                )


# ---------------------------------------------------------------------------
# Check D — monitoring-rules alert label contract (black-hole guard)
# ---------------------------------------------------------------------------
# The mdapi Alertmanager parent route is a deliberate black-hole: an alert
# without team=mdapi (mdapi-watchdog for the deadman) is evaluated, fires, and
# is silently dropped at routing. 94 alerts — the entire imported Ceph pack
# among them — sat in that state until 2026-07-06. This check makes the label
# contract structural.
#
# The component taxonomy is DERIVED, never restated here (2026-08-27). It used
# to be a literal set in this file, which made it the fourth hand-maintained
# copy alongside components.json, adapter.py's INTERNAL_COMPONENTS and
# monitoring-rules/_README.md — and two of the four had silently drifted:
# adapter.py did not know Security/Automation/Joplin were deliberately
# internal, and this file filed Platform/Backups/NTP as internal-only when
# components.json had mapped all three publicly since 2026-05-25. Anyone
# trusting that comment would have labelled a private alert `component:
# Platform` and published it.
#
# Now there is one place to edit: the adapter ConfigMap. Add a component to
# components.json (public) or to INTERNAL_COMPONENTS (private) and this lint
# follows automatically. Companion runtime check: f/probe/fact_integrity_check
# fact `statuspage_components_are_driven`.


def _statuspage_taxonomy() -> tuple[set[str], set[str]]:
    """(public, internal) `component:` labels, read from the adapter ConfigMap.

    Hard-exits on any parse problem instead of degrading. A partial parse would
    reject perfectly good rules and send someone hunting a phantom label bug;
    an empty one would reject every labelled rule at once. Neither is silent,
    but both are confusing — so say exactly what went wrong and stop."""
    path = REPO / "monitoring-statuspage-adapter" / "adapter-cm.yml"
    try:
        docs = [d for d in yaml.safe_load_all(path.read_text()) if isinstance(d, dict)]
    except (OSError, yaml.YAMLError) as e:
        sys.exit(f"[RULES-COMPONENT] cannot read {path.name} to derive the component "
                 f"taxonomy: {e}")

    data = next((d.get("data") or {} for d in docs
                 if d.get("kind") == "ConfigMap"
                 and "components.json" in (d.get("data") or {})), None)
    if data is None:
        sys.exit(f"[RULES-COMPONENT] no ConfigMap carrying components.json in "
                 f"{path.name} — the component taxonomy cannot be derived.")

    try:
        public = set(json.loads(data["components.json"]))
    except (KeyError, json.JSONDecodeError) as e:
        sys.exit(f"[RULES-COMPONENT] components.json in {path.name} is not parseable "
                 f"JSON: {e}")

    m = re.search(r"INTERNAL_COMPONENTS\s*=\s*\{([^}]*)\}", data.get("adapter.py", ""))
    if not m:
        sys.exit(f"[RULES-COMPONENT] could not find INTERNAL_COMPONENTS in "
                 f"{path.name}'s adapter.py — refusing to guess the internal-only set.")
    internal = set(re.findall(r'"([^"]+)"', m.group(1)))

    both = public & internal
    if both:
        sys.exit(f"[RULES-COMPONENT] {sorted(both)} are BOTH mapped in components.json "
                 f"and declared internal-only in adapter.py — a component cannot be "
                 f"public and private at once.")
    if not public:
        sys.exit(f"[RULES-COMPONENT] components.json in {path.name} is empty.")
    return public, internal


RULE_PUBLIC_COMPONENTS, RULE_INTERNAL_COMPONENTS = _statuspage_taxonomy()
RULE_COMPONENTS = RULE_PUBLIC_COMPONENTS | RULE_INTERNAL_COMPONENTS
# Severities the adapter turns into a non-operational public state.
RULE_STATUSPAGE_SEVERITIES = {"critical", "warning"}
RULE_STATUSPAGE_VALUES = {"include", "exclude"}
RULE_SEVERITIES = {"critical", "warning", "info"}
RULE_TEAMS = {"mdapi", "mdapi-watchdog"}
# component inherited from series labels (blackbox Probe targetLabels):
RULE_COMPONENT_EXEMPT = {"SyntheticProbeFailing", "SyntheticProbeSlowResponse",
                         "SyntheticProbeTLSExpiringSoon",
                         # `count by (component)` over the Probe targets: inherited too
                         "SyntheticProbesWidespreadFailing"}
# the deadman: severity none by design, routed by its own VMAC on team:
RULE_FULL_EXEMPT = {"WatchdogMdapi"}

# `statuspage` is a DECISION, never a default (infra-wbbnw, 2026-11-04). The
# adapter publishes every warning/critical alert with a public component unless
# it carries `statuspage: exclude`, so an unlabelled new rule defaulted to
# "strangers see this". Internal hygiene alerts drove the public Platform
# component to major_outage three times (2026-10-09, twice on 2026-11-04), and
# a census found 146 of 259 unlabelled public-component rules were internal
# hygiene nobody had opted out. Every warning/critical alert that CAN reach the public page —
# public component, or a SyntheticProbe* rule that inherits one per target —
# must now say `include` (user-visible service state) or `exclude` (internal:
# probe stale, precursor, drift, redundancy loss with the service up).
# `include` on an internal component is rejected too: it promises a public
# effect the adapter never delivers. The adapter itself only acts on `exclude`.
_statuspage_driven: dict[str, int] = {}


def _check_statuspage_label(name: str, lab: dict, where: str) -> None:
    sp = lab.get("statuspage")
    comp = lab.get("component")
    if sp is not None and sp not in RULE_STATUSPAGE_VALUES:
        errors.append(
            f"[RULES-STATUSPAGE] {where}: statuspage={sp!r} — must be one of "
            f"{sorted(RULE_STATUSPAGE_VALUES)}."
        )
        return
    if comp in RULE_INTERNAL_COMPONENTS:
        if sp == "include":
            errors.append(
                f"[RULES-STATUSPAGE] {where}: statuspage='include' on internal "
                f"component {comp!r} — the adapter never publishes it; drop the label."
            )
        return
    reachable = comp in RULE_PUBLIC_COMPONENTS or name in RULE_COMPONENT_EXEMPT
    if not reachable or lab.get("severity") not in RULE_STATUSPAGE_SEVERITIES:
        return
    if sp is None:
        errors.append(
            f"[RULES-STATUSPAGE] {where}: severity={lab.get('severity')} on public "
            f"component {comp!r} needs an explicit `statuspage: include` (strangers "
            "see a user-visible outage) or `statuspage: exclude` (internal hygiene: "
            "probe/metric stale, precursor, drift, redundancy loss)."
        )
    elif sp == "include" and comp is not None:
        _statuspage_driven[comp] = _statuspage_driven.get(comp, 0) + 1


_seen_prefix: dict[str, str] = {}
## rglob, not glob: monitoring-rules/ is split into nested sub-bundles
## (batch-jobs/ since infra-3rm.33, the helm release Secret ceiling), and a
## top-level-only glob let a nested file merge with no contract check at all.
for path in sorted((REPO / "monitoring-rules").rglob("*.yml")):
    rel = path.relative_to(REPO).as_posix()
    m = re.match(r"^(\d+[a-z]?)-", path.name)
    if m:
        if m.group(1) in _seen_prefix:
            errors.append(
                f"[RULES-NUMBERING] {rel} collides with "
                f"{_seen_prefix[m.group(1)]} on prefix {m.group(1)} — pick the "
                "next free number (letter suffix only for a related sub-series)."
            )
        else:
            _seen_prefix[m.group(1)] = rel
    for doc in load_docs(path):
        ## VMRule as well as PrometheusRule. The operator converts the latter
        ## into the former, so both end up as VMRules in-cluster and both carry
        ## the same label contract — but this check used to read PrometheusRule
        ## only, and four files here ship a VMRule directly. Those bypassed the
        ## whole contract: `component: Media` sat outside the taxonomy for as
        ## long as the file existed, invisible to CI, and was caught only by the
        ## daily statuspage_components_are_driven fact, which reads the cluster
        ## rather than these files. Found 2026-09-01.
        if not isinstance(doc, dict) or doc.get("kind") not in ("PrometheusRule", "VMRule"):
            continue
        if doc.get("metadata", {}).get("labels", {}).get("monitoring-stack") != "mdapi":
            errors.append(
                f"[RULES-SELECTOR] {rel}: {doc.get('kind')} "
                f"{doc.get('metadata', {}).get('name')} lacks `monitoring-stack: "
                "mdapi` — vmalert will never load it."
            )
        for grp in (doc.get("spec", {}).get("groups") or []):
            for rule in (grp.get("rules") or []):
                if "alert" not in rule:
                    continue
                name = rule["alert"]
                lab = rule.get("labels") or {}
                where = f"{rel}: alert {name}"
                if lab.get("team") not in RULE_TEAMS:
                    errors.append(
                        f"[RULES-TEAM] {where}: team={lab.get('team')!r} — the "
                        "parent route black-holes it; nobody will ever be notified."
                    )
                if name in RULE_FULL_EXEMPT:
                    continue
                if lab.get("severity") not in RULE_SEVERITIES:
                    errors.append(
                        f"[RULES-SEVERITY] {where}: severity={lab.get('severity')!r} "
                        f"not in {sorted(RULE_SEVERITIES)}."
                    )
                if name not in RULE_COMPONENT_EXEMPT and lab.get("component") not in RULE_COMPONENTS:
                    errors.append(
                        f"[RULES-COMPONENT] {where}: component={lab.get('component')!r} "
                        "is not in the taxonomy. That taxonomy is DERIVED from "
                        "monitoring-statuspage-adapter/adapter-cm.yml — add the "
                        "component to components.json (public: it will degrade "
                        "mdapi.statuspage.io) or to INTERNAL_COMPONENTS (private: "
                        "Pushover grouping only). Do not edit lint.py."
                    )
                # `service` names the SUBJECT of the alert (2026-09-25). Without it an
                # alert inherits the scrape target's `service` — pushgateway,
                # kube-state-metrics, rook-ceph-mgr — and OpenObserve Incidents, which
                # correlate on service + namespace, merge unrelated alerts into one
                # "pushgateway" incident. Convention: monitoring-rules/_README.md.
                if not lab.get("service"):
                    errors.append(
                        f"[RULES-SERVICE] {where}: no `service` label — name the "
                        "affected workload/subject (see monitoring-rules/_README.md, "
                        "'service / namespace labels'), or the alert is attributed "
                        "to whatever exporter scraped the metric."
                    )
                _check_statuspage_label(name, lab, where)


# UNDRIVEN at lint time: a public component whose every rule opts out sits
# "operational" forever — the same false promise the runtime fact
# statuspage_components_are_driven guards, which reads only `component`.
for _comp in sorted(RULE_PUBLIC_COMPONENTS - set(_statuspage_driven)):
    errors.append(
        f"[RULES-STATUSPAGE] public component {_comp!r} has no warning/critical "
        "rule with `statuspage: include` — nothing can ever degrade it."
    )

# ---------------------------------------------------------------------------
# Check E — helm v4 dash-run shredding guard (fleet-agent >= v0.15 / helm v4)
# ---------------------------------------------------------------------------
# helm v4's action.fixDocSeparators mis-detects the second `---` group inside
# a run of dashes as a document separator (its line-start guard can't look
# back once the scan index is 0 after consuming the first group). Any run of
# >= 6 dashes in RENDERED template output — e.g. a `# --- section ------`
# comment ruler inside ConfigMap data fed from Helm values — is shredded into
# bogus YAML docs; 1-2-dash remnants become scalar documents and the bundle
# fails with:  ErrApplied ... error merging manifests: ... wrong node kind:
# expected MappingNode but got ScalarNode: node contents: --
# (mail bundle outage-adjacent incident 2026-08-20; runs of <= 5 dashes are
# safe — in rendered ConfigMap data 6 also survived and every run of 7..24
# failed, so the 6 threshold is conservative by one).
#
# WHAT IS EXPOSED — "every bundle is a Helm release" is true, but it does NOT
# mean every bundle's manifests are helm-template-rendered (infra-92mj).
# fixDocSeparators runs only in annotateAndMerge, on helm's rendered TEMPLATE
# files. Fleet v0.15.4 render/helm.go turns a chart-less bundle's manifests
# into chart *Files* under raw-yaml/, and its post-renderer injects them
# after that merge, so they never pass through it. Proved with the v0.15.4
# `fleet test` renderer and live: 9 raw bundles ship 10-72-dash runs in
# ConfigMap data (rke2-ingress-nginx-config modsec, ingress nextcloud rule
# exclusions, litellm, jump, openbao-bootstrap, ...) and are all Ready.
# Widening this check to raw manifests would fail healthy bundles. What IS
# rendered (Fleet bundlereader.DetermineStyle):
#   - a remote chart (helm.chart repo/OCI ref): the VALUES we feed it.
#   - a local chart (helm.chart is a dir holding Chart.yaml, or a root
#     Chart.yaml): our values, the chart's values.yaml, and its templates/.
#   - a chart-less, non-kustomize bundle's root templates/ dir: its files,
#     plus the bundle's values (that is what those templates consume).
# Values are walked as PARSED strings, so YAML comments in a values file
# (which never reach rendered output) are not flagged, while runs inside
# block scalars (the real hazard) are. Template files are scanned as raw text
# with only Go-template comments removed: a YAML `# ------` comment in a
# template IS rendered output and was shredded in testing. Limitation:
# rulers inside a remote chart's own templates are out of this repo's reach.

RE_DASH_RUN = re.compile(r"-{6,}")
RE_GOTPL_COMMENT = re.compile(r"\{\{-?\s*/\*.*?\*/\s*-?\}\}", re.S)
E_WHY = ("helm v4 (fleet-agent >= v0.15) shreds runs of >= 6 dashes in "
         "rendered output into bogus YAML docs -> bundle ErrApplied 'wrong "
         "node kind ... node contents: --'. Use `===` rulers instead "
         "(2026-08-20 mail bundle incident).")


def e_walk_strings(node, keypath=""):
    """Yield (keypath, string) for every string leaf in a values structure."""
    if isinstance(node, str):
        yield keypath, node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from e_walk_strings(v, f"{keypath}.{k}" if keypath else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from e_walk_strings(v, f"{keypath}[{i}]")


def e_check_values(source_desc: str, data):
    for keypath, s in e_walk_strings(data):
        if RE_DASH_RUN.search(s):
            run = max(len(m.group(0)) for m in RE_DASH_RUN.finditer(s))
            errors.append(
                f"[HELM4-DASH-RUN] {source_desc}: values key `{keypath}` "
                f"contains a run of {run} dashes. {E_WHY}"
            )


def e_check_template_dir(tpl_dir: pathlib.Path, exts: tuple[str, ...] | None):
    """Scan helm-rendered template files as text, Go-template comments removed.
    Mirrors helm's annotateAndMerge: `_*` partials and NOTES.txt never reach
    fixDocSeparators. `exts` limits to what Fleet copies into a generated chart."""
    for f in sorted(tpl_dir.rglob("*")):
        if not f.is_file() or f.name.startswith("_") or f.name == "NOTES.txt":
            continue
        if exts is not None and f.suffix not in exts:
            continue
        text = RE_GOTPL_COMMENT.sub("", f.read_text(errors="replace"))
        for lineno, line in enumerate(text.splitlines(), 1):
            runs = RE_DASH_RUN.findall(line)
            if runs:
                errors.append(
                    f"[HELM4-DASH-RUN] {f.relative_to(REPO)}:{lineno}: rendered "
                    f"template line contains a run of {max(map(len, runs))} "
                    f"dashes. {E_WHY}"
                )


def e_check_helm_values(fleet_yaml: pathlib.Path, label: str, helm: dict):
    bundle_dir = fleet_yaml.parent
    if isinstance(helm.get("values"), dict):
        e_check_values(f"{fleet_yaml.relative_to(REPO)} ({label}.values)",
                       helm["values"])
    for vf in helm.get("valuesFiles") or []:
        vpath = bundle_dir / vf
        if not vpath.exists():
            warnings.append(
                f"[HELM4-DASH-RUN] {fleet_yaml.relative_to(REPO)}: valuesFiles "
                f"entry {vf} not found next to the fleet file."
            )
            continue
        for doc in load_docs(vpath):
            if doc is not None:
                e_check_values(str(vpath.relative_to(REPO)), doc)


# infra-dghdy: bundles allowed to keep more than max_history.CAP revisions.
try:
    MH_EXEMPT = max_history.load_exemptions((REPO / max_history.EXEMPT_FILE).read_text())
except (OSError, ValueError) as e:
    sys.exit(f"[HELM-MAXHISTORY] cannot read {max_history.EXEMPT_FILE}: {e}")
mh_seen: set[str] = set()

for fleet_yaml in sorted(REPO.rglob("fleet.y*ml")):
    if any(part.startswith(".") for part in fleet_yaml.relative_to(REPO).parts):
        continue                     # nested checkouts under dot-dirs: not bundles
    if is_vendored(fleet_yaml.parent.relative_to(REPO).as_posix()):
        continue                     # upstream content inside a vendored chart
    docs = load_docs(fleet_yaml)
    root = docs[0] if docs and isinstance(docs[0], dict) else {}
    helm = root.get("helm") or {}
    bundle_dir = fleet_yaml.parent
    mh_rel = fleet_yaml.relative_to(REPO).as_posix()
    mh_seen.add(mh_rel)
    mh_problem = max_history.problem(fleet_yaml.read_text(), exempt=mh_rel in MH_EXEMPT)
    if mh_problem:                   # infra-dghdy: every revision is a cached Secret
        errors.append(f"[HELM-MAXHISTORY] {mh_rel}: {mh_problem}")
    chart = helm.get("chart") or ""
    local_chart = None
    if chart and (bundle_dir / chart / "Chart.yaml").is_file():
        local_chart = bundle_dir / chart
    elif not chart and not helm.get("repo") and (bundle_dir / "Chart.yaml").is_file():
        local_chart = bundle_dir
    kustomize_dir = (root.get("kustomize") or {}).get("dir") or ""
    rendered_tpl_dir, tpl_exts = None, None
    if local_chart is not None:
        rendered_tpl_dir = local_chart / "templates"
    elif not chart and not (bundle_dir / kustomize_dir / "kustomization.yaml").is_file():
        # chart-less raw-YAML bundle: Fleet moves root templates/*.{yaml,yml,json}
        # into a generated chart's templates/; everything else is raw-yaml/.
        rendered_tpl_dir = bundle_dir / "templates"
        tpl_exts = (".yaml", ".yml", ".json")
    if (local_chart is None and not chart
            and (rendered_tpl_dir is None or not rendered_tpl_dir.is_dir())):
        continue                     # pure raw manifests: injected post-render
    e_check_helm_values(fleet_yaml, "helm", helm)
    for tc in root.get("targetCustomizations") or []:
        tc_helm = (tc or {}).get("helm") or {}
        e_check_helm_values(fleet_yaml,
                            f"targetCustomizations[{tc.get('name')}].helm",
                            tc_helm)
    if local_chart is not None:
        vpath = local_chart / "values.yaml"
        if vpath.is_file():
            for doc in load_docs(vpath):
                if doc is not None:
                    e_check_values(str(vpath.relative_to(REPO)), doc)
    if rendered_tpl_dir is not None and rendered_tpl_dir.is_dir():
        e_check_template_dir(rendered_tpl_dir, tpl_exts)

for mh_gone in max_history.stale(MH_EXEMPT, mh_seen):
    errors.append(f"[HELM-MAXHISTORY] {max_history.EXEMPT_FILE} lists {mh_gone}, "
                  f"which is not a bundle any more; delete the entry")


# ---------------------------------------------------------------------------
# Check F — generated dashboards must match their source
# ---------------------------------------------------------------------------
# Two things in this repo are GENERATED and committed, and both used to rot in
# silence:
#
#   F1  dashboards/Overview/mdapi-rack.json  <- dashboards/rack-twin-gen.py
#       The generator lived at ~/bin/rack-twin-gen.py until 2026-09-05: 250 KB of
#       generated output was versioned while its source was not, so the JSON
#       could only be regenerated from one un-versioned copy on one machine,
#       and a hand-edit to the JSON was indistinguishable from a real change.
#
#   F2  grafana-dashboards-cm.yml            <- dashboards/*/*.json
#       Only the ConfigMap reaches Grafana. Editing a dashboard JSON and
#       forgetting `dashboards/regen-cm.sh` changes nothing in the cluster while
#       the diff looks complete — and the reverse bit for real on 2026-09-04,
#       when a DELETED dashboard was still being served because the CM had not
#       been regenerated.
#
# Both are now build failures. Neither check needs a cluster, and the generator
# is stdlib-only so it runs in the existing python:3.13-alpine lint job.
# ⛔ If this ever fails on a machine where it passes elsewhere, suspect a Python
# version difference in json.dumps spacing before suspecting the dashboard.

DASH_DIR = REPO / "monitoring-grafana" / "dashboards"
GEN = DASH_DIR / "rack-twin-gen.py"
GEN_OUT = DASH_DIR / "Overview" / "mdapi-rack.json"

if GEN.exists():
    import subprocess
    try:
        proc = subprocess.run([sys.executable, str(GEN), "--stdout"],
                              capture_output=True, text=True, timeout=120)
        if proc.returncode != 0:
            errors.append(
                f"[DASH-GEN] {GEN.relative_to(REPO)} exited {proc.returncode}: "
                f"{(proc.stderr or '').strip()[:300]}"
            )
        elif not GEN_OUT.exists():
            errors.append(f"[DASH-GEN] {GEN_OUT.relative_to(REPO)} is missing — "
                          f"run: python3 {GEN.relative_to(REPO)}")
        else:
            # Compare PARSED, not raw text: trailing-newline and key-order noise
            # would otherwise fail a dashboard that is byte-for-byte equivalent.
            try:
                fresh = json.loads(proc.stdout)
                onfile = json.loads(GEN_OUT.read_text())
                if fresh != onfile:
                    errors.append(
                        f"[DASH-GEN] {GEN_OUT.relative_to(REPO)} is STALE or was "
                        f"hand-edited — it does not match the output of "
                        f"{GEN.relative_to(REPO)}. Regenerate and re-embed:\n"
                        f"          python3 {GEN.relative_to(REPO)} && "
                        f"./{DASH_DIR.relative_to(REPO)}/regen-cm.sh"
                    )
            except json.JSONDecodeError as e:
                errors.append(f"[DASH-GEN] output of {GEN.relative_to(REPO)} is not "
                              f"parseable JSON: {e}")
    except (OSError, subprocess.SubprocessError) as e:
        warnings.append(f"[DASH-GEN] could not run {GEN.relative_to(REPO)}: {e}")

CM_PATH = REPO / "monitoring-grafana" / "grafana-dashboards-cm.yml"
if CM_PATH.exists() and DASH_DIR.is_dir():
    embedded: dict[str, dict] = {}
    for doc in load_docs(CM_PATH):
        if not isinstance(doc, dict) or doc.get("kind") != "ConfigMap":
            continue
        name = ((doc.get("metadata") or {}).get("name") or "")
        if not name.startswith("grafana-dashboards-"):
            continue
        for key, body in (doc.get("data") or {}).items():
            if key.endswith(".json"):
                try:
                    embedded[key] = json.loads(body)
                except json.JSONDecodeError as e:
                    errors.append(f"[DASH-CM] {name}/{key} is not parseable JSON: {e}")

    on_disk: dict[str, dict] = {}
    for folder in sorted(p for p in DASH_DIR.iterdir() if p.is_dir()):
        for jf in sorted(folder.glob("*.json")):
            try:
                on_disk[jf.name] = json.loads(jf.read_text())
            except json.JSONDecodeError as e:
                errors.append(f"[DASH-CM] {jf.relative_to(REPO)} is not parseable "
                              f"JSON: {e}")

    missing = sorted(set(on_disk) - set(embedded))
    extra = sorted(set(embedded) - set(on_disk))
    drifted = sorted(k for k in set(on_disk) & set(embedded)
                     if on_disk[k] != embedded[k])
    if missing or extra or drifted:
        bits = []
        if missing: bits.append(f"never embedded: {', '.join(missing)}")
        # `extra` is the 2026-09-04 shape: the file is gone, the CM still serves it.
        if extra:   bits.append(f"still in the ConfigMap after being deleted "
                                f"from disk: {', '.join(extra)}")
        if drifted: bits.append(f"embedded copy differs from the file: "
                                f"{', '.join(drifted)}")
        errors.append(
            "[DASH-CM] grafana-dashboards-cm.yml is out of sync with "
            "dashboards/*/*.json — " + "; ".join(bits) +
            ". Run: ./monitoring-grafana/dashboards/regen-cm.sh"
        )


# ---------------------------------------------------------------------------
# (F) Every bundle directory must appear in fleet-paths.txt
#
# gitrepo/mdapi-prod enumerates spec.paths explicitly (a null paths renders an
# extra catch-all bundle that duplicates the whole repo against etcd's 1.5 MiB
# per-object ceiling). The permanent cost is that Fleet discovers NOTHING.
#
# On 2026-09-22 the falco/ bundle merged with a green pipeline and deployed
# nothing: no Bundle was ever created, while the GitRepo reported Ready=True and
# Stalled=False. Every signal said healthy. This check is the thing that would
# have caught it, in the MR, instead of an hour later.
#
# ⭐ Two GitRepos, two lists (infra-7rog.41.6, 2026-11-23). `qa/` bundles are
# rendered by the QA cluster's own standalone Fleet (qa-paths.txt), never by
# gitrepo/mdapi-prod: that cluster is a third-party cloud that may hold only
# synthetic or anonymised data. Checking a qa/ directory against fleet-paths.txt
# yields the one instruction that must never be followed ("add it to
# fleet-paths.txt" = ship it to prod), so qa/ bundles are checked against
# qa-paths.txt instead. Cross-listing (either direction) is a test failure:
# tests/test_qa_bundles_never_reach_prod.py.
# 2026-11-24: a second off-prod cluster, mdapi-ci (the `spot` GitLab runner), kept
# apart from QA because QA may hold only synthetic data while CI pods hold real
# checkouts. OFF_PROD is the one table of prefix -> path list; the test pins it.
# ---------------------------------------------------------------------------
PATHS_FILE = REPO / "fleet-paths.txt"
OFF_PROD = {
    "qa": REPO / "qa-paths.txt",
    "spot-ci": REPO / "spot-ci-paths.txt",
}
if PATHS_FILE.exists():
    # ⛔ Do NOT shell out to `git ls-files` here: the fleet-lint image has no git
    # binary, and this check died with FileNotFoundError the first time it ran in
    # CI while passing locally. rglob + the dot-part exclusion is the same filter
    # all_yaml_files() uses, and it drops .git and .claude/worktrees/* alike —
    # which matters, because a nested agent worktree is a full second copy of
    # every bundle.
    bundle_dirs = {
        p.parent.relative_to(REPO).as_posix()
        for p in REPO.rglob("fleet.y*ml")
        if p.name in ("fleet.yaml", "fleet.yml")
        and not any(part.startswith(".") for part in p.relative_to(REPO).parts)
        # A fleet.yaml shipped INSIDE a vendored upstream chart is upstream content,
        # not a bundle of ours — it must not be listed, and Fleet must not render it.
        and not is_vendored(p.parent.relative_to(REPO).as_posix())
    }
    bundle_dirs.discard(".")          # a root fleet.yaml must NEVER be a path

    # Fleet RECURSES into every listed path, so a directory whose ancestor is
    # also a bundle must not be listed separately: listing both renders that
    # bundle twice in one git job, and the losing write stalls the GitRepo —
    # which freezes bundling for the entire repo, not just that bundle.
    def _covered(d: str) -> bool:
        parts = d.split("/")
        return any("/".join(parts[:i]) in bundle_dirs for i in range(1, len(parts)))

    expected = {d for d in bundle_dirs if not _covered(d)}

    def _listed(path_file):
        return {
            ln.strip() for ln in path_file.read_text().splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")
        }

    def _under(prefix: str, d: str) -> bool:
        return d == prefix or d.startswith(prefix + "/")

    def _off_prod(d: str) -> bool:
        return any(_under(prefix, d) for prefix in OFF_PROD)

    # The PROD list: fleet-paths.txt, minus every off-prod prefix (each belongs to
    # its own cluster's GitRepo and must not reach prod).
    expected = {d for d in expected if not _off_prod(d)}
    listed = _listed(PATHS_FILE)

    for d in sorted(expected - listed):
        errors.append(
            f"[FLEET-PATHS] bundle directory '{d}/' is not in fleet-paths.txt, so "
            f"gitrepo/mdapi-prod will NOT render it — the MR would merge green and "
            f"deploy nothing. Add '{d}' to fleet-paths.txt, and after merge: "
            f"kubectl --context mdapi-rancher -n fleet-default patch "
            f"gitrepos.fleet.cattle.io mdapi-prod --type=json "
            f"-p '[{{\"op\":\"add\",\"path\":\"/spec/paths/-\",\"value\":\"{d}\"}}]'"
        )
    for d in sorted(listed - expected):
        why = ("it is covered by a listed ancestor (Fleet recurses)"
               if _covered(d) else "no fleet.ya?ml exists there any more")
        warnings.append(
            f"[FLEET-PATHS] fleet-paths.txt lists '{d}' but {why} — remove it here "
            f"and from the live GitRepo's spec.paths."
        )

    # Each off-prod list, whole (its cluster's GitRepo renders it as-is).
    for prefix, list_file in OFF_PROD.items():
        if not list_file.exists():
            errors.append(f"[FLEET-PATHS] {list_file.name} is missing: the {prefix}/ "
                          f"cluster's Fleet GitRepo has no path list to render.")
            continue
        mine = {d for d in bundle_dirs if _under(prefix, d)}
        on_list = _listed(list_file)
        for d in sorted(mine - on_list):
            errors.append(
                f"[FLEET-PATHS] {prefix}/ bundle '{d}/' is not in {list_file.name}, so "
                f"that cluster's Fleet GitRepo will not render it — the MR would merge "
                f"green and deploy nothing. Add '{d}' to {list_file.name} (never to "
                f"fleet-paths.txt: that ships it to prod)."
            )
        for d in sorted(on_list - mine):
            errors.append(
                f"[FLEET-PATHS] {list_file.name} lists '{d}' but no {prefix}/ fleet.ya?ml "
                f"exists there — remove it; if it is a prod bundle it would ship prod "
                f"manifests to a third-party cluster."
            )


# ---------------------------------------------------------------------------
# (G) No Keycloak BUILD-TIME option in the env of an OPTIMIZED Keycloak
#
# On 2026-09-22 (fleet !438) and again 2026-09-23 14:12Z, KC_TRACING_ENABLED /
# KC_TRACING_SAMPLER_TYPE were added to keycloak/keycloak-deploy.yml. Both are
# build-time options. The image runs `start --optimized` (options baked in by
# `kc.sh build` in the mdapi/keycloak Dockerfile), and an optimized server that
# is handed a build-time option whose value differs from the baked one prints
# ONE line and exits — both replicas CrashLoopBackOff, SSO down estate-wide.
# Build-time options belong in the Dockerfile ENV block before `kc.sh build`.
#
# ⭐ The list is DERIVED, not recalled: it is the option set printed by
# `kc.sh build --help-all` of the image in use (Keycloak 26.7.4, captured
# 2026-09-23 from the running keycloak pod). `build --help-all` lists exactly
# the build-time options. Re-capture it on a Keycloak MAJOR/MINOR bump:
#   kubectl -n keycloak exec deploy/keycloak -- /opt/keycloak/bin/kc.sh build --help-all
# Env form: KC_ + upper-cased option with '-' -> '_'. `<name>`/`<datasource>`
# options are prefix families.
#
# Scope: only containers started with `--optimized`. envuassu's keycloak runs
# plain `start` (auto-build at boot), where build-time env is legitimate.
# ---------------------------------------------------------------------------
KC_BUILD_EXACT = {
    "KC_DB", "KC_DB_DRIVER", "KC_EVENT_METRICS_USER_ENABLED", "KC_FEATURES",
    "KC_FEATURES_DISABLED", "KC_FIPS_MODE", "KC_HEALTH_ENABLED",
    "KC_HTTP_MANAGEMENT_HEALTH_ENABLED", "KC_HTTP_MANAGEMENT_RELATIVE_PATH",
    "KC_HTTP_RELATIVE_PATH", "KC_HTTPS_CLIENT_AUTH", "KC_HTTPS_MANAGEMENT_CLIENT_AUTH",
    "KC_LEGACY_OBSERVABILITY_INTERFACE", "KC_LOG_MDC_ENABLED", "KC_METRICS_ENABLED",
    "KC_OPENAPI_ENABLED", "KC_OPENAPI_UI_ENABLED", "KC_TELEMETRY_LOGS_ENABLED",
    "KC_TELEMETRY_METRICS_ENABLED", "KC_TRACING_ENABLED", "KC_TRACING_JDBC_ENABLED",
    "KC_TRACING_SAMPLER_TYPE", "KC_TRANSACTION_XA_ENABLED", "KC_VAULT",
}
KC_BUILD_PREFIX = (
    "KC_DB_DRIVER_", "KC_DB_HEALTH_EXCLUDE_", "KC_DB_KIND_", "KC_FEATURE_",
    "KC_TRANSACTION_XA_ENABLED_",
)
# Grandfathered: a build-time option whose runtime value is IDENTICAL to the
# baked one is accepted by Keycloak (the check is "differs from what is
# persisted"). Only KC_DB is allowed, and only at this exact value — it has
# been `postgres` in the Dockerfile since the image's first build. Anything
# that moves with the image (tracing, features, health, metrics) is NOT
# allowlisted: keycloak is Lane-A (:latest, its digest re-pinned by Renovate), so
# the baked value can change under a manifest that did not, which is the 09-22
# failure shape.
KC_BUILD_ALLOW = {"KC_DB": "postgres"}


def kc_is_build_time(name: str) -> bool:
    return name in KC_BUILD_EXACT or name.startswith(KC_BUILD_PREFIX)


for path in all_yaml_files():
    for doc in load_docs(path):
        if not isinstance(doc, dict) or doc.get("kind") not in C_WORKLOAD_KINDS:
            continue
        name = (doc.get("metadata") or {}).get("name", "?")
        spec = (((doc.get("spec") or {}).get("template") or {}).get("spec") or {})
        for c in spec.get("containers", []) or []:
            if not isinstance(c, dict):
                continue
            argv = [str(a) for a in (c.get("command") or []) + (c.get("args") or [])]
            if "keycloak" not in str(c.get("image", "")) or "--optimized" not in argv:
                continue
            for ev in c.get("env", []) or []:
                if not isinstance(ev, dict):
                    continue
                en = str(ev.get("name", ""))
                if not kc_is_build_time(en):
                    continue
                if en in KC_BUILD_ALLOW and "valueFrom" not in ev \
                        and str(ev.get("value")) == KC_BUILD_ALLOW[en]:
                    continue
                errors.append(
                    f"[KC-BUILD-TIME] {path.relative_to(REPO)}: {name}/"
                    f"{c.get('name', '?')} sets {en}, a Keycloak BUILD-TIME option, "
                    f"on a container started with --optimized. An optimized "
                    f"Keycloak EXITS on a build-time value that differs from the "
                    f"baked one (SSO outage 2026-09-22). Put it in the "
                    f"mdapi/keycloak Dockerfile ENV block before `kc.sh build`."
                )


# ---------------------------------------------------------------------------
# (H) litellm: models are declared in EXACTLY ONE place
#
# The gateway has served its deployments from litellm's DB
# (`LiteLLM_ProxyModelTable`) since the infra-frbx cutover of 2026-10-21, and
# from `model_list` in this ConfigMap before that. Both shapes are legal; both
# at once, or neither, is a defect:
#
#   model_list present, `models` NOT in supported_db_objects
#       -> the file is the source of truth (the pre-cutover shape).
#   no model_list, `models` IN supported_db_objects
#       -> the DB is the source of truth (the shape since 2026-10-21).
#
# ⛔ BOTH -> every model_name loads TWICE. The reconcile upserts by
#    `model_info.id` (router.py::upsert_deployment); a file entry's id is
#    generated at startup and a DB row's was generated when it was imported, so
#    they never match. The router then load-balances 50/50 between two
#    deployments of the same name that drift apart on the next UI edit,
#    /v2/model/info grows to 2 entries per name (breaking every probe that
#    counts them), and the upstream sees double the traffic.
# ⛔ NEITHER -> the router serves nothing. With store_model_in_db on and
#    `models` absent from the allowlist the DB rows are dead weight and the
#    eviction is immediate and silent; with the flag off there is no model list
#    anywhere at all.
#
# ⚠ `supported_db_objects` is an ALLOWLIST and OMITTING it means "load
# everything", so an omitted key counts as `models` being present. That reading
# is what makes a bare `store_model_in_db: true` fail here instead of passing.
#
# The two MODEL-SHAPE invariants that used to be file checks moved to the
# runtime probes when the list left this repo, because a UI edit is now how a
# model changes and no lint can see one:
#   * guardrails + native /v1/messages passthrough (the masking defect, see
#     litellm_supported_endpoints_native_anthropic_passthrough_2026_10_02) ->
#     f/probe/litellm_guardrail_coverage, litellm_guardrail_native_message_conflicts
#   * a `-gheim` twin must be its base plus exactly `gheim-rt-guard` ->
#     f/probe/litellm_contract, check 7 (twin parity)
# ⛔ Do not "restore" either as a file check: with no model_list in the repo it
# would parse zero entries and report green while checking nothing.
# ---------------------------------------------------------------------------
LITELLM_DIR_REL = "litellm/"
LITELLM_CONFIG_KEY = "config.yaml"          # a ConfigMap DATA KEY, not a filename

_litellm_configs_scanned = 0
for path in all_yaml_files():
    rel = path.relative_to(REPO).as_posix()
    if not rel.startswith(LITELLM_DIR_REL):
        continue
    for doc in load_docs(path):
        if not isinstance(doc, dict) or doc.get("kind") != "ConfigMap":
            continue
        cm_name = (doc.get("metadata") or {}).get("name", "?")
        body = (doc.get("data") or {}).get(LITELLM_CONFIG_KEY)
        if body is None:
            continue                        # a litellm ConfigMap that is not the config
        try:
            cfg = yaml.safe_load(body)
        except yaml.YAMLError as e:
            # An unparseable config must be an ERROR, not a skip — skipping is how
            # this check would end up green while measuring nothing.
            errors.append(f"[LITELLM-DB-MODELS] {rel} ({cm_name}/"
                          f"{LITELLM_CONFIG_KEY}) is not parseable YAML: {e}")
            continue
        if not isinstance(cfg, dict):
            continue
        _litellm_configs_scanned += 1
        general = cfg.get("general_settings") or {}
        if not isinstance(general, dict):
            general = {}
        allow = general.get("supported_db_objects")
        models_from_db = bool(general.get("store_model_in_db")) and (
            allow is None or (isinstance(allow, list) and "models" in allow))
        file_models = cfg.get("model_list")
        has_file_models = isinstance(file_models, list) and len(file_models) > 0
        where = f"{rel} ({cm_name}/{LITELLM_CONFIG_KEY})"
        if models_from_db and has_file_models:
            errors.append(
                f"[LITELLM-DB-MODELS] {where}: declares {len(file_models)} "
                f"model_list entries AND loads models from the DB "
                f"(store_model_in_db with `models` in supported_db_objects). The "
                f"two do not replace each other — the reconcile upserts by "
                f"model_info.id and the ids never match — so every model_name "
                f"would load twice. Keep exactly one source: either drop `models` "
                f"from supported_db_objects, or remove model_list and let the DB "
                f"serve the deployments (the 2026-10-21 cutover shape)."
            )
        elif not models_from_db and not has_file_models:
            errors.append(
                f"[LITELLM-DB-MODELS] {where}: serves NO models — there is no "
                f"model_list and the DB is not a model source either "
                f"(store_model_in_db={general.get('store_model_in_db')!r}, "
                f"supported_db_objects={allow!r}; an omitted allowlist means "
                f"\"load everything\"). Nothing would be routable."
            )

if _litellm_configs_scanned == 0:
    errors.append(
        f"[LITELLM-DB-MODELS] measured NOTHING: no ConfigMap under "
        f"{LITELLM_DIR_REL} carries a `data.{LITELLM_CONFIG_KEY}` that parses to "
        f"a mapping. That is the shape this check parses, so a renamed file, "
        f"ConfigMap or data key silently disarms it — this error is the tripwire. "
        f"Repoint the check at the new location here in lint.py."
    )


# ---------------------------------------------------------------------------
# Check G — served Little Snitch rule groups must stay BOUNDED
# ---------------------------------------------------------------------------
# mac-rules/ feeds a Little Snitch REMOTE RULE GROUP, which is a firewall policy
# on mbp-mda that nobody reviews before it applies. Nothing about the merge
# proves the rules are sane: a typo or a bad paste can publish "allow incoming,
# any process, any remote, any port" and the Mac adopts it on its next refresh.
# There is no undo click — the file IS the policy.
#
# So the parsed rule set is the invariant, not the file's existence:
#
#   * every ALLOW rule must name a remote scope and its ports. `remote: any`
#     (or no remote at all) is the whole internet, on every port, for any
#     process — the single mistake this check exists to make impossible.
#   * a path-keyed process rule is a WARNING: Homebrew's Cellar path is
#     versioned (`python@3.14/3.14.8_2/…`), so the rule silently orphans on a
#     patch bump — port-keyed rules are why household.lsrules has no `process`
#     path at all.
#   * deny / ask rules are unconstrained: they only ever remove access.
#
# An unparseable body is an ERROR, not a skip — skipping is how this check goes
# green while measuring nothing (same reasoning as LITELLM-DB-MODELS above).
# ---------------------------------------------------------------------------
LSRULES_SUFFIX = ".lsrules"
LS_REMOTE_KEYS = ("remote", "remote-addresses", "remote-hosts", "remote-domains")
LS_REMOTE_VALUES = {"any", "local-net", "multicast", "broadcast", "bonjour",
                    "dns-servers", "bpf"}
LS_ACTIONS = {"allow", "deny", "ask"}

_lsrules_found = 0


def _ls_where(rel: str, cm_name: str, key: str) -> str:
    return f"{rel} ({cm_name}/{key})"


for path in all_yaml_files():
    rel = path.relative_to(REPO).as_posix()
    for doc in load_docs(path):
        if not isinstance(doc, dict) or doc.get("kind") != "ConfigMap":
            continue
        cm_name = (doc.get("metadata") or {}).get("name", "?")
        data = doc.get("data") or {}
        if not isinstance(data, dict):
            continue
        for key, body in data.items():
            if not str(key).endswith(LSRULES_SUFFIX):
                continue
            where = _ls_where(rel, cm_name, str(key))
            # Counted BEFORE parsing: a body that fails to parse has still been
            # FOUND, so only a renamed key should trip the "measured nothing"
            # tripwire below.
            _lsrules_found += 1
            try:
                group = json.loads(body)
            except (json.JSONDecodeError, TypeError) as e:
                errors.append(
                    f"[LSRULES-BOUNDED] {where}: not valid JSON ({e}). Little "
                    f"Snitch rejects the whole group and keeps the previous "
                    f"rules, so the merge would look applied and change nothing."
                )
                continue
            if not isinstance(group, dict):
                errors.append(f"[LSRULES-BOUNDED] {where}: top level is not a "
                              f"JSON object.")
                continue
            rules = group.get("rules")
            if not isinstance(rules, list) or not rules:
                errors.append(
                    f"[LSRULES-BOUNDED] {where}: no `rules` array (or it is "
                    f"empty). A subscribed group with no rules still replaces "
                    f"the previous fetch — an empty file is a silent 'deny "
                    f"nothing / allow nothing' switch, not a no-op."
                )
                continue
            if not group.get("name"):
                warnings.append(f"[LSRULES-BOUNDED] {where}: no top-level `name`.")
            for i, rule in enumerate(rules):
                at = f"{where} rules[{i}]"
                if not isinstance(rule, dict):
                    errors.append(f"[LSRULES-BOUNDED] {at}: not a JSON object.")
                    continue
                action = rule.get("action")
                if action not in LS_ACTIONS:
                    errors.append(
                        f"[LSRULES-BOUNDED] {at}: action={action!r} is not one "
                        f"of allow/deny/ask — an unrecognised action is not a "
                        f"safe default in a file nobody reviews before it lands."
                    )
                    continue
                if action != "allow":
                    continue                    # deny/ask only remove access
                remote_key = next(
                    (k for k in LS_REMOTE_KEYS if rule.get(k) not in (None, [], "")), None)
                if remote_key is None:
                    errors.append(
                        f"[LSRULES-BOUNDED] {at}: ALLOW with no remote scope — "
                        f"Little Snitch reads that as any host on any network. "
                        f"Name at least one of {', '.join(LS_REMOTE_KEYS)}."
                    )
                    continue
                if remote_key == "remote":
                    if rule["remote"] not in LS_REMOTE_VALUES:
                        errors.append(
                            f"[LSRULES-BOUNDED] {at}: remote="
                            f"{rule['remote']!r} is not one of "
                            f"{sorted(LS_REMOTE_VALUES)}."
                        )
                        continue
                    if rule["remote"] == "any":
                        errors.append(
                            f"[LSRULES-BOUNDED] {at}: ALLOW with `remote: any` — "
                            f"the whole internet (or the whole LAN, for an "
                            f"incoming rule) for the named process. Use "
                            f"`local-net`, or list addresses/hosts/domains."
                        )
                        continue
                if rule.get("ports") in (None, "", []):
                    errors.append(
                        f"[LSRULES-BOUNDED] {at}: ALLOW with no `ports` — every "
                        f"port for that remote. A subscribed rule cannot be "
                        f"reviewed before it applies, so the port list is the "
                        f"thing that bounds the blast radius."
                    )
                    continue
                proc = str(rule.get("process") or "")
                if proc.startswith("/opt/homebrew/") or "/Cellar/" in proc:
                    warnings.append(
                        f"[LSRULES-BOUNDED] {at}: process is a versioned "
                        f"Homebrew path ({proc}) — it orphans on the next patch "
                        f"bump. Prefer a port-keyed rule."
                    )

if _lsrules_found == 0:
    errors.append(
        f"[LSRULES-BOUNDED] measured NOTHING: no ConfigMap data key ends in "
        f"`{LSRULES_SUFFIX}`. This check parses the SERVER side of the Little "
        f"Snitch subscription, so a renamed file, ConfigMap or key silently "
        f"disarms it — this error is the tripwire. Repoint the check here."
    )


# ---------------------------------------------------------------------------
# Check H — a non-root VolSync mover must be able to write its restic cache
#
# VolSync creates the cache PVC itself and a fresh ext4 root is root:root 0755.
# A mover pinned to runAsUser != 0 without fsGroup cannot write it, and since
# restic 0.19 (VolSync 0.17) that is FATAL — nextcloud and envuassu stopped
# backing up on 2026-10-27; before that they had run cacheless for 10 weeks,
# re-reading the repository index from B2 every night.
#
# fsGroup is deliberately NOT the remedy this check asks for: it re-groups the
# whole read-write snapshot clone on every run. The remedy is a cache class
# whose mkfsParams carry `root_owner=<uid>:` (volsync/cache-storageclasses/).
# Classes are read from THIS repo, so a typo'd or Harvester-made class fails.
# ---------------------------------------------------------------------------
_rs_found = 0
_root_owner_classes: dict[str, str] = {}      # class name -> mkfsParams
_movers: list[tuple[str, str, dict]] = []     # (where, kind, restic spec)

for path in all_yaml_files():
    rel = path.relative_to(REPO).as_posix()
    for doc in load_docs(path):
        if not isinstance(doc, dict):
            continue
        kind = doc.get("kind")
        name = (doc.get("metadata") or {}).get("name", "?")
        if kind == "StorageClass":
            params = doc.get("parameters") or {}
            _root_owner_classes[name] = str(params.get("mkfsParams") or "")
        elif kind in ("ReplicationSource", "ReplicationDestination"):
            restic = (doc.get("spec") or {}).get("restic")
            if isinstance(restic, dict):
                if kind == "ReplicationSource":
                    _rs_found += 1
                _movers.append((f"{rel} ({kind} {name})", kind, restic))

for where, kind, restic in _movers:
    msc = restic.get("moverSecurityContext") or {}
    uid = msc.get("runAsUser")
    if uid in (None, 0) or msc.get("fsGroup") is not None:
        continue                    # root owns a root-owned cache; fsGroup chgrps it
    cls = restic.get("cacheStorageClassName")
    mkfs = _root_owner_classes.get(cls or "", "")
    if not re.search(rf"root_owner={uid}:", mkfs):
        errors.append(
            f"[VOLSYNC-CACHE-OWNER] {where}: mover runs as uid {uid} with no "
            f"fsGroup, but cacheStorageClassName={cls!r} is not a class in this "
            f"repo whose mkfsParams carry `root_owner={uid}:`. VolSync's cache "
            f"is born root:root 0755, restic cannot write CACHEDIR.TAG, and "
            f"restic >= 0.19 fails the backup. Use (or add) "
            f"volsync-cache-uid{uid} in volsync/cache-storageclasses/."
        )

if _rs_found == 0:
    errors.append(
        "[VOLSYNC-CACHE-OWNER] measured NOTHING: no ReplicationSource with a "
        "`restic` spec was found. A moved or renamed backup layout silently "
        "disarms this check — this error is the tripwire. Repoint it here."
    )


# ---------------------------------------------------------------------------
# Check — duplicate YAML keys, and managed-by labels in a Helm bundle
#
# WHY (infra-r9mzd.183). The 2026-12-12 envuassu webroot cutover lost 25 min to
# both. A patch carried a second `volumes:` key: PyYAML and kustomize both take
# the last one silently, so the `-data-ceph` override vanished and all three
# Deployments went Pending on a claim that does not exist — after a green
# pipeline. A PVC declared `app.kubernetes.io/managed-by: Fleet` while Fleet
# stamps its own value, so the objectset never converged, the bundle parked on
# Modified and held the Deployment repoint with it. The checks live in
# tools/ci/yaml_traps.py; tests/test_yaml_traps.py holds the shapes.
# ---------------------------------------------------------------------------
for path in all_yaml_files():
    for line, key in yaml_traps.duplicate_keys(path.read_text()):
        errors.append(
            f"[DUP-KEY] {path.relative_to(REPO)}:{line}: duplicate mapping key "
            f"{key!r}. The later key wins silently and the earlier entry "
            f"disappears from what deploys. Merge them into one key."
        )

_helm_kustomize_dirs = yaml_traps.helm_kustomize_dirs(REPO, exclude=is_vendored)
for kdir in _helm_kustomize_dirs:
    for path in sorted(kdir.rglob("*.y*ml")):
        rel = path.relative_to(REPO).as_posix()
        if is_vendored(rel):
            continue
        for kind, name, label in yaml_traps.managed_by_labels(load_docs(path)):
            errors.append(
                f"[HELM-BUNDLE-LABEL] {rel}: {kind} {name} declares {label}. "
                f"Fleet stamps that label itself on a Helm release's objects, "
                f"the objectset never converges, and the whole bundle parks on "
                f"Modified — holding every later object in it. Drop the label."
            )

if not _helm_kustomize_dirs:
    errors.append(
        "[HELM-BUNDLE-LABEL] measured NOTHING: no bundle declares both `helm:` "
        "and `kustomize: dir:`. Discovery is broken, not the estate — this "
        "error is the tripwire. Repoint it here."
    )


# ---------------------------------------------------------------------------
# Report
# ---------------------------------------------------------------------------
for w in warnings:
    print(f"WARN  {w}")
for e in errors:
    print(f"FAIL  {e}")

if errors:
    print(f"\n{len(errors)} error(s), {len(warnings)} warning(s).")
    sys.exit(1)
print(f"OK — {len(warnings)} warning(s), 0 errors.")
