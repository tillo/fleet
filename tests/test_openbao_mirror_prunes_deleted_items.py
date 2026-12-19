"""The OpenBao mirror must remove what Akeyless no longer holds, and must never mass-delete.

WHY THIS EXISTS (2026-12-04, infra-p6q07.14):

openbao-mirror only ever WROTE. Every item deleted or retired in Akeyless lived on in
OpenBao: 132 stale keys were found, including a revoked bucket-wide B2 key, garage's TLS CA
key and a cluster kubeconfig. A retired credential that survives in the warm standby is not
retired.

Pruning is the dangerous half of a mirror. The first hand-made Akeyless listing that day came
back EMPTY (list-items is not recursive): a prune driven by it would have destroyed all 836
OpenBao keys. So `plan` deletes only when the run was clean, the listing is plausibly whole,
and the number to delete is small. Anything else refuses and deletes NOTHING.

prune.py is a key of the mirror ConfigMap, imported by mirror.py from /script; CI loads it
from the manifest so the tested code is the deployed code.
"""

import pathlib
import types
import unittest

import yaml

CM = pathlib.Path(__file__).resolve().parent.parent / "openbao-mirror" / "openbao-mirror-configmap.yml"


def load(key: str) -> str:
    return yaml.safe_load(CM.read_text())["data"][key]


def prune_module() -> types.ModuleType:
    mod = types.ModuleType("prune")
    exec(compile(load("prune.py"), "prune.py", "exec"), mod.__dict__)
    return mod


P = prune_module()
BAO = [f"app/k{i}" for i in range(100)]


class Plan(unittest.TestCase):
    def plan(self, akeyless, bao=BAO, errors=0):
        return P.plan(akeyless, bao, errors=errors)

    def test_deletes_exactly_the_keys_akeyless_no_longer_holds(self):
        todo, why = self.plan(BAO[:97])
        self.assertEqual((todo, why), (["app/k97", "app/k98", "app/k99"], None))

    def test_in_sync_deletes_nothing(self):
        self.assertEqual(self.plan(BAO), ([], None))

    def test_new_akeyless_items_are_not_a_reason_to_delete(self):
        self.assertEqual(self.plan(BAO + ["app/new"]), ([], None))

    def test_an_empty_listing_deletes_nothing(self):
        todo, why = self.plan([])
        self.assertEqual(todo, [])
        self.assertIn("listing", why)

    def test_a_shrunken_listing_deletes_nothing(self):
        # 85 of 100: below the floor, however few are "missing" per hour.
        todo, why = self.plan(BAO[:85], bao=BAO)
        self.assertEqual(todo, [])
        self.assertIn("listing", why)

    def test_the_floor_is_the_fraction_of_openbao(self):
        self.assertEqual(self.plan(BAO[:90])[1], None)        # exactly 90 %: allowed
        self.assertIsNotNone(self.plan(BAO[:89])[1])          # below: refused

    def test_more_than_the_cap_deletes_nothing(self):
        bao = [f"app/k{i}" for i in range(1000)]
        todo, why = self.plan(bao[:1000 - P.MAX_DELETE - 1], bao=bao)
        self.assertEqual(todo, [])
        self.assertIn(str(P.MAX_DELETE), why)

    def test_exactly_the_cap_is_allowed(self):
        bao = [f"app/k{i}" for i in range(1000)]
        todo, why = self.plan(bao[:1000 - P.MAX_DELETE], bao=bao)
        self.assertEqual((len(todo), why), (P.MAX_DELETE, None))

    def test_any_mirror_error_deletes_nothing(self):
        todo, why = self.plan(BAO[:99], errors=1)
        self.assertEqual(todo, [])
        self.assertIn("error", why)

    def test_cap_is_twenty(self):
        self.assertEqual((P.MAX_DELETE, P.MIN_LISTED_FRACTION), (20, 0.9))


class Rel(unittest.TestCase):
    def test_akeyless_name_to_openbao_path(self):
        self.assertEqual(P.rel("/mdapi/volsync/repo/x/b2-key"), "volsync/repo/x/b2-key")
        self.assertEqual(P.rel("/other/x"), "other/x")


class Wiring(unittest.TestCase):
    """mirror.py must actually call the plan, and only through it."""

    def test_mirror_imports_prune_and_deletes_only_what_plan_returns(self):
        src = load("mirror.py")
        self.assertIn("import prune", src)
        self.assertIn("prune.plan(", src)
        self.assertEqual(src.count('method="DELETE"'), 1, "one delete call site, fed by prune.plan")

    def test_mirror_policy_may_delete_metadata(self):
        boot = (CM.parent.parent / "openbao-bootstrap" / "openbao-bootstrap-configmap.yml").read_text()
        block = boot.split("bao policy write mirror - <<'POL'\n")[1].split("    POL\n")[0]
        self.assertIn('path "mdapi/metadata/*" { capabilities = ["list","read","delete"] }', block)


if __name__ == "__main__":
    unittest.main()
