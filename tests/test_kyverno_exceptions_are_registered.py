"""Every Kyverno PolicyException is a dated, owned, reasoned entry in ONE register.

WHY THIS FILE EXISTS (2026-12-04, infra-yo6x7.4)
A Kyverno PolicyException is an accepted false positive or an accepted risk: from the
moment it applies, a policy stops reporting (later: refusing) what it covers. User
decisions 2026-12-03/04: exceptions live in git, in kyverno-mdapi/exceptions/, and an MR
that carries the owner, the reason, the bead and the dates IS the approval (no separate
reviewer gate). The longest grant is 180 days. Kyverno 1.20 cannot expire an exception
itself (no time function in exception CEL; measured: `time.now()` is an undeclared
reference), so f/security/kyverno_exception_register removes an expired file by MR,
and alerts 14 days before.

Kyverno honours exceptions ONLY in namespace kyverno (kyverno/values.yml
features.policyExceptions.namespace), so one written anywhere else would sit in git
looking like a grant while doing nothing.

WHAT IS ASSERTED
- every PolicyException (kyverno.io or policies.kyverno.io) is under
  kyverno-mdapi/exceptions/, one per file named after it, in namespace kyverno;
- it carries mdapi.ch/exception-{owner,reason,bead,granted,expires}: a bead id, a reason
  of at least a sentence, ISO dates, expires after granted and at most 180 days later.
"""
from __future__ import annotations

import datetime as dt
import re
import unittest

import fleetlib

REGISTER = "kyverno-mdapi/exceptions/"
GROUPS = ("kyverno.io/", "policies.kyverno.io/")
ANN = "mdapi.ch/exception-"
REQUIRED = ("owner", "reason", "bead", "granted", "expires")
MAX_DAYS = 180
BEAD = re.compile(r"^infra-[a-z0-9]+(\.[0-9]+)*$")
MIN_REASON = 20


def is_exception(doc: dict) -> bool:
    return doc.get("kind") == "PolicyException" and str(doc.get("apiVersion", "")).startswith(GROUPS)


def problems(path: str, doc: dict) -> list[str]:
    """Everything wrong with one PolicyException document found at `path`; [] when it is a valid entry."""
    meta = doc.get("metadata") or {}
    name, ann = meta.get("name", ""), meta.get("annotations") or {}
    out = []
    if not path.startswith(REGISTER) or path.rsplit("/", 1)[-1] not in (f"{name}.yml", f"{name}.yaml"):
        out.append(f"must live in {REGISTER}{name}.yml")
    if meta.get("namespace") != "kyverno":
        out.append("namespace must be kyverno: Kyverno ignores exceptions anywhere else")
    missing = [k for k in REQUIRED if not str(ann.get(ANN + k, "")).strip()]
    if missing:
        return out + [f"missing annotation(s): {', '.join(ANN + k for k in missing)}"]
    if not BEAD.match(ann[ANN + "bead"]):
        out.append(f"{ANN}bead {ann[ANN + 'bead']!r} is not a bead id (infra-...)")
    if len(ann[ANN + "reason"].strip()) < MIN_REASON:
        out.append(f"{ANN}reason must say why (at least {MIN_REASON} characters)")
    try:
        granted = dt.date.fromisoformat(ann[ANN + "granted"])
        expires = dt.date.fromisoformat(ann[ANN + "expires"])
    except ValueError:
        return out + ["granted/expires must be ISO dates (YYYY-MM-DD)"]
    if not granted < expires <= granted + dt.timedelta(days=MAX_DAYS):
        out.append(f"expires must be after granted and at most {MAX_DAYS} days later")
    return out


def register() -> list[tuple[str, dict]]:
    return [(p, d) for p in fleetlib.tracked_yaml() for d in fleetlib.load_docs(p) if is_exception(d)]


def valid(name="allow-x", path=None, **ann):
    """A well-formed entry; keyword args override its annotations (None removes one)."""
    base = {"owner": "Martino Dell'Ambrogio", "reason": "upstream chart sets hostPath for its log dir",
            "bead": "infra-yo6x7.4", "granted": "2026-12-04", "expires": "2027-06-01"}
    base.update(ann)
    doc = {"apiVersion": "policies.kyverno.io/v1", "kind": "PolicyException",
           "metadata": {"name": name, "namespace": "kyverno",
                        "annotations": {ANN + k: v for k, v in base.items() if v is not None}}}
    return path or f"{REGISTER}{name}.yml", doc


class TheRegisterInGit(unittest.TestCase):
    def test_every_exception_in_the_repo_is_a_valid_entry(self):
        for path, doc in register():
            with self.subTest(path=path, name=doc["metadata"].get("name")):
                self.assertEqual(problems(path, doc), [])


class WhatAnEntryMustCarry(unittest.TestCase):
    def test_a_complete_entry_passes(self):
        self.assertEqual(problems(*valid()), [])

    def test_the_legacy_kind_counts_too(self):
        path, doc = valid()
        doc["apiVersion"] = "kyverno.io/v2"
        self.assertTrue(is_exception(doc))
        self.assertFalse(is_exception({"apiVersion": "v1", "kind": "PolicyException"}))

    def test_outside_the_register_or_misnamed_fails(self):
        self.assertTrue(problems(*valid(path="falco/allow-x.yml")))
        self.assertTrue(problems(*valid(path=REGISTER + "other-name.yml")))

    def test_any_other_namespace_fails(self):
        path, doc = valid()
        doc["metadata"]["namespace"] = "falco"
        self.assertIn("namespace must be kyverno", " ".join(problems(path, doc)))

    def test_each_annotation_is_required(self):
        for key in REQUIRED:
            with self.subTest(key=key):
                self.assertIn(ANN + key, " ".join(problems(*valid(**{key: None}))))

    def test_bead_and_reason_are_real(self):
        self.assertTrue(problems(*valid(bead="TODO")))
        self.assertTrue(problems(*valid(reason="fp")))

    def test_180_days_at_most_and_never_backwards(self):
        self.assertEqual(problems(*valid(granted="2026-12-04", expires="2027-06-02")), [])  # day 180
        self.assertTrue(problems(*valid(granted="2026-12-04", expires="2027-06-03")))      # day 181
        self.assertTrue(problems(*valid(granted="2026-12-04", expires="2026-12-04")))
        self.assertTrue(problems(*valid(expires="next year")))


if __name__ == "__main__":
    unittest.main()
