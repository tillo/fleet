"""A DefectDojo upgrade cannot silently break the Windmill jobs that read its tables.

Since 2026-12-03 f/security/defectdojo_metrics and f/security/dd_dt_bridge read
DefectDojo's database over SQL (read-only logins dd_metrics / dd_bridge, column grants
in defectdojo-mdapi/defectdojo-pg.yml): the API could not serve the record at a sane
cost. A table read couples them to DefectDojo's schema, and a chart bump is a Renovate
MR that may automerge. Two gates:
- at run time each job checks its CONTRACT before querying (named failure + gauge);
- BEFORE the merge, CI job `defectdojo-sql-contract` (tools/ci/defectdojo_contract_gate.py)
  reads the migrations the new DefectDojo version adds and fails the MR when one
  renames, removes or alters a contract column, or drops/renames a contract table.
These tests pin the gate's offline parts: the contract it reads from the GRANT lines,
and what it calls a hit. The network part (chart index, GitHub) runs only in that job.
"""

import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("gate", ROOT / "tools/ci/defectdojo_contract_gate.py")
gate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gate)

PG = (ROOT / "defectdojo-mdapi/defectdojo-pg.yml").read_text()


class ContractFromGrants(unittest.TestCase):
    def test_reads_every_granted_column_of_both_logins(self):
        c = gate.contract(PG)
        self.assertIn("sla_expiration_date", c["dojo_finding"])   # dd_metrics, wrapped line
        self.assertIn("component_name", c["dojo_finding"])        # dd_bridge
        self.assertIn("dojo_risk_acceptance_accepted_findings", c)  # whole-table grant
        self.assertIn("dojo_tagulous_product_tags", c)

    def test_a_grant_wrapped_over_two_comment_lines_is_read_whole(self):
        text = ("  ##   GRANT SELECT (id, severity,\n"
                "  ##                 mitigated) ON dojo_finding TO x;\n")
        self.assertEqual(gate.contract(text), {"dojo_finding": {"id", "severity", "mitigated"}})


class Fields(unittest.TestCase):
    def test_tables_and_columns_map_to_django_models_and_fields(self):
        f = gate.fields({"dojo_finding": {"test_id", "severity"},
                         "dojo_product_tags": {"product_id", "tagulous_product_tags_id"},
                         "dojo_risk_acceptance_accepted_findings": {"finding_id"}})
        self.assertEqual(f, {("finding", "test"), ("finding", "severity"),
                             ("product", "tags"), ("risk_acceptance", "accepted_findings")})

    def test_models_are_the_tables_own_models(self):
        self.assertEqual(gate.models({"dojo_finding": set(), "dojo_product_tags": set(),
                                      "dojo_tagulous_product_tags": set()}),
                         {"finding", "tagulous_product_tags"})


MIGRATION = '''
class Migration(migrations.Migration):
    operations = [
        migrations.AddField(model_name="finding", name="epss", field=models.FloatField()),
        migrations.RemoveField(
            model_name="finding",
            name="sla_expiration_date",
        ),
        migrations.RenameField(model_name='risk_acceptance', old_name='accepted_by', new_name='owner_name'),
        migrations.AlterField(model_name="product", name="tags", field=TagField()),
        migrations.AlterField(model_name="product", name="description", field=models.TextField()),
        migrations.DeleteModel(name="Tagulous_Product_tags"),
        migrations.RunSQL("UPDATE dojo_finding SET severity = 'High' WHERE severity = 'high'"),
    ]
'''


class Hits(unittest.TestCase):
    def setUp(self):
        self.c = {"dojo_finding": {"id", "severity", "sla_expiration_date"},
                  "dojo_risk_acceptance": {"accepted_by"},
                  "dojo_product_tags": {"product_id", "tagulous_product_tags_id"},
                  "dojo_tagulous_product_tags": {"id", "name"}}

    def test_every_operation_on_a_contract_column_or_table_is_a_hit(self):
        got = gate.hits("0316_x.py", MIGRATION, self.c)
        self.assertEqual(got, [
            "0316_x.py: RemoveField finding.sla_expiration_date",
            "0316_x.py: RenameField risk_acceptance.accepted_by",
            "0316_x.py: AlterField product.tags",
            "0316_x.py: DeleteModel tagulous_product_tags",
            "0316_x.py: RunSQL names dojo_finding",
        ])

    def test_adding_a_field_or_touching_other_columns_is_not_a_hit(self):
        text = ('migrations.AddField(model_name="finding", name="epss")\n'
                'migrations.AlterField(model_name="finding", name="description")\n')
        self.assertEqual(gate.hits("0316_y.py", text, self.c), [])


class Reviewed(unittest.TestCase):
    def test_a_reviewed_hit_is_reported_but_does_not_fail(self):
        ack = {"0315_x.py: AlterField product.name": "adds a unique constraint; type unchanged"}
        failing, reviewed = gate.split(["0315_x.py: AlterField product.name", "0316_y.py: RemoveField finding.id"], ack)
        self.assertEqual(failing, ["0316_y.py: RemoveField finding.id"])
        self.assertEqual(reviewed, ["0315_x.py: AlterField product.name — adds a unique constraint; type unchanged"])

    def test_the_reviewed_file_gives_a_reason_for_every_entry(self):
        ack = gate.reviewed(open(ROOT / gate.ACK).read())
        self.assertTrue(ack, "the reviewed file is empty: the 3.5 hits were reviewed")
        self.assertTrue(all(isinstance(r, str) and len(r) > 10 for r in ack.values()))


class Versions(unittest.TestCase):
    def test_the_chart_version_is_read_from_fleet_yaml(self):
        self.assertEqual(gate.chart_version("helm:\n  chart: defectdojo\n  version: 1.9.74\n"), "1.9.74")

    def test_new_migrations_are_those_only_the_new_version_has(self):
        self.assertEqual(gate.new_migrations(["0314_a.py", "__init__.py"],
                                             ["0314_a.py", "0315_b.py", "0316_c.py", "__init__.py"]),
                         ["0315_b.py", "0316_c.py"])


if __name__ == "__main__":
    unittest.main()
