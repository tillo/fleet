"""user-patches.sh must work on the DMS 17 AND the DMS 18 Dovecot layout.

DMS 18 ships its own Dovecot config (CHANGELOG v18.0.0, #4861): Debian's
conf.d/10-auth.conf and conf.d/auth-ldap.conf.ext are gone, the enabled auth
features are copied to features.d/auth-ldap.conf and features.d/auth-oauth2.conf.
user-patches.sh edited the old files in place, so on 18 the SMTP AUTH room check
would find no LDAP passdb and fail closed (submission off) and the OAuth2 picker
could not switch DMS's own oauth2 passdb off. It also chown'ed a file to group
`docker`, which DMS 18 renames to `vmail` (same GID 5000).

One `dovecot-layout` block probes the layout and sets AL plus dms_oauth2_off; the
test runs that block against a fake v17 tree and a fake v18 tree, so the same
script is proven on the live 17 image and on the 18 image before it rolls.
"""

from __future__ import annotations

import re
import subprocess
import tempfile
import textwrap
import unittest
from pathlib import Path

from tests.fleetlib import repo_root

VALUES = (repo_root() / "mail" / "docker-mailserver" / "values.yml").read_text()


def raw_layout_block() -> str:
    m = re.search(r"^( *)# BEGIN dovecot-layout.*?\n(.*?)^\1# END dovecot-layout", VALUES, re.S | re.M)
    assert m, "no dovecot-layout block in values.yml"
    return m.group(2)


def layout_block() -> str:
    return textwrap.dedent(raw_layout_block())


LOCAL_CONF = "service decode2text {\n      executable = script /usr/lib/dovecot/decode2text.sh\n      user = docker\n}\n"


def run(tree: Path, vmail_user: str = "docker") -> str:
    (tree / "local.conf").write_text(LOCAL_CONF)
    script = (f"DOVECOT_ETC={tree}\nVMAIL_USER={vmail_user}\n" + layout_block()
              + 'echo "AL=$AL"\ndms_oauth2_off\n')
    return subprocess.run(["bash", "-euc", script], capture_output=True, text=True, check=True).stdout


class UserPatchesRunOnBothLayouts(unittest.TestCase):
    def test_dms17_layout_edits_the_debian_files(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            t = Path(d)
            (t / "conf.d").mkdir()
            (t / "conf.d" / "auth-ldap.conf.ext").write_text("passdb ldap {\n  driver = ldap\n}\n")
            (t / "conf.d" / "10-auth.conf").write_text("!include auth-oauth2.conf.ext\n!include auth-ldap.conf.ext\n")
            out = run(t)
            self.assertIn(f"AL={t}/conf.d/auth-ldap.conf.ext", out)
            self.assertEqual((t / "local.conf").read_text(), LOCAL_CONF, "a no-op on DMS 17")
            self.assertEqual((t / "conf.d" / "10-auth.conf").read_text(),
                             "#!include auth-oauth2.conf.ext\n!include auth-ldap.conf.ext\n")

    def test_dms18_layout_uses_features_d(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            t = Path(d)
            (t / "features.d").mkdir()
            (t / "features.d" / "auth-ldap.conf").write_text("passdb ldap {\n  driver = ldap\n}\n")
            (t / "features.d" / "auth-oauth2.conf").write_text("passdb oauth2 {\n}\n")
            out = run(t, vmail_user="vmail")
            self.assertIn(f"AL={t}/features.d/auth-ldap.conf", out)
            # dovecot.cf lands in local.conf, read LAST; DMS 18 has no user `docker`
            # (canary 2026-12-29: "service(decode2text) User doesn't exist: docker").
            self.assertIn("      user = vmail\n", (t / "local.conf").read_text())
            self.assertFalse((t / "features.d" / "auth-oauth2.conf").exists(),
                             "DMS's own oauth2 passdb must be off so only the picker door is left")
            self.assertTrue((t / "features.d" / "auth-ldap.conf").exists())

    def test_no_layout_specific_path_outside_the_block(self) -> None:
        outside = VALUES.replace(raw_layout_block(), "")
        for path in ("conf.d/10-auth.conf", "conf.d/auth-ldap.conf.ext", "features.d/auth-"):
            self.assertNotIn(path, outside.replace("# ", "#"), f"{path} hard-coded outside dovecot-layout")

    def test_no_reference_to_the_renamed_docker_group(self) -> None:
        self.assertIsNone(re.search(r"chown\s+\S*:docker\b|chgrp\s+docker\b", VALUES),
                          "DMS 18 renames group docker to vmail; use the GID")


if __name__ == "__main__":
    unittest.main()
