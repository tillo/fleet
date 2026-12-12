#!/usr/bin/env python3
"""Two bundle traps that parse clean, render clean and deploy wrong.

WHY (infra-r9mzd.183). The envuassu webroot cutover on 2026-12-12 lost 25
minutes to both of them, and neither was visible to any gate:

  1. DUPLICATE MAPPING KEY. A kustomize patch carried a second `volumes:` key.
     PyYAML and kustomize both accept it silently and the later key wins, so
     the earlier entry (the `-data-ceph` claim override) vanished from every
     rendered pod. All three Deployments went Pending on a claim that does not
     exist -- after the merge, so the pipeline was green.

  2. managed-by IN A HELM BUNDLE. A kustomize-added PVC declared
     `app.kubernetes.io/managed-by: Fleet`. Fleet/Rancher stamps that label on
     the objects a Helm release owns, so the objectset diff never converged:
     the bundle parked on `Modified` and held every later object in it,
     including the Deployment repoint. Fleet reported the bundle Ready-looking
     while nothing moved.

Both are shapes an author reaches for naturally. lint.py turns these into
errors, and tests/test_yaml_traps.py holds the shapes.

⚠️ Scope is deliberate: duplicate keys are checked in every authored YAML file
(the same set lint.py already walks), the label only under the `kustomize.dir`
of a bundle that declares `helm:`. A kustomize-only bundle has no Helm release
to disagree with.
"""

import pathlib

import yaml

MANAGED_BY = "app.kubernetes.io/managed-by"


def _duplicates(node, out):
    """Collect duplicate keys in a composed node tree, depth-first."""
    if isinstance(node, yaml.MappingNode):
        seen = set()
        for key_node, value_node in node.value:
            key = getattr(key_node, "value", None)
            if key != "<<":                     # `<<` is YAML's merge, not a key
                if isinstance(key, str):
                    if key in seen:
                        out.append((key_node.start_mark.line + 1, key))
                    seen.add(key)
            _duplicates(value_node, out)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _duplicates(item, out)


def duplicate_keys(text: str) -> list[tuple[int, str]]:
    """Every duplicate mapping key in a YAML text, as (line, key).

    Line numbers count from 1 and cover every document. A merge key (`<<`)
    never counts, and an explicit key overriding a merged one is ordinary YAML.
    Unparseable text returns no findings here: lint.py's load_docs() already
    warns on the parse error, and double-reporting one file reads as two bugs.
    """
    try:
        docs = list(yaml.compose_all(text, Loader=yaml.SafeLoader))
    except yaml.YAMLError:
        return []
    out: list[tuple[int, str]] = []
    for doc in docs:
        if doc is not None:
            _duplicates(doc, out)
    return out


def managed_by_labels(docs) -> list[tuple[str, str, str]]:
    """Objects declaring app.kubernetes.io/managed-by, as (kind, name, label=value).

    Labels only: the annotation is not what the objectset compares. Non-mapping
    documents and objects without metadata are skipped.
    """
    out: list[tuple[str, str, str]] = []
    for doc in docs:
        if not isinstance(doc, dict):
            continue
        meta = doc.get("metadata")
        if not isinstance(meta, dict):
            continue
        labels = meta.get("labels")
        if not isinstance(labels, dict):
            continue
        value = labels.get(MANAGED_BY)
        if value is None:
            continue
        kind = doc.get("kind") or "?"
        name = meta.get("name") or "?"
        out.append((kind, name, f"{MANAGED_BY}={value}"))
    return out


def helm_kustomize_dirs(root, exclude=None) -> list[pathlib.Path]:
    """Every `kustomize.dir` belonging to a bundle that also declares `helm:`.

    `exclude` takes a repo-relative marker path and drops it when it returns
    True -- lint.py passes its vendored-tree predicate. A `dir` that resolves
    outside its own bundle is dropped: that is a broken bundle, not a place to
    lint.
    """
    root = pathlib.Path(root)
    keep = exclude or (lambda rel: False)
    out: list[pathlib.Path] = []
    markers = sorted({p for name in ("fleet.yaml", "fleet.yml") for p in root.rglob(name)})
    for marker in markers:
        rel = marker.relative_to(root)
        if any(part.startswith(".") for part in rel.parts) or keep(rel.as_posix()):
            continue
        try:
            spec = yaml.safe_load(marker.read_text()) or {}
        except yaml.YAMLError:
            continue
        if not isinstance(spec, dict):
            continue
        if not isinstance(spec.get("helm"), dict) or not isinstance(spec.get("kustomize"), dict):
            continue
        d = spec["kustomize"].get("dir")
        if not isinstance(d, str) or not d:
            continue
        target = (marker.parent / d).resolve()
        try:
            target.relative_to(marker.parent.resolve())
        except ValueError:
            continue
        out.append(target)
    return out
