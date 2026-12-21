"""storage_class_overrides: one app's block-tier class, alone (ferry133/jg-extras#49).

jcom 2026-12-19: moving one app's volume meant changing db_storage_class, and
because `storageClassName` on a bound claim is immutable, every other app with
a block-tier PVC failed its dry-run in the same push. jg-extras#50 and
jg-base#303 make each PVC read `${<APP>_STORAGE_CLASS:=${DB_STORAGE_CLASS}}`;
this field is how a cluster sets those names.

What is asserted, and why each one:
  - absent field -> no `*_STORAGE_CLASS` key beyond the four that existed. A
    render that wrote db_storage_class's value out for every app would put the
    shared switch back, and would still "work".
  - a written key -> exactly that `<KEY>_STORAGE_CLASS`, nothing else moves:
    DB_STORAGE_CLASS, DEFAULT_STORAGE_CLASS and the *_IS_DEFAULT selectors are
    the same as without it (the default StorageClass is not an input here).
  - cue refuses a misspelt key and a class outside the block tier. A typo that
    rendered nothing would look exactly like a move that has not reconciled.
  - an app put on local-path keeps accept_node_pinning required on a cluster
    whose database tier is longhorn — and the control without it passes, so the
    failure is about the override and not about the fixture.

Renders with the real makejinja and vets with the real cue, through
check-tenant-render.py's harness, like test_instances_render.py.
"""

from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
_spec = importlib.util.spec_from_file_location("check_tenant_render",
                                               ROOT / "scripts" / "check-tenant-render.py")
ctr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ctr)

SECRETS = "kubernetes/components/sops/cluster-secrets.sops.yaml"
EXISTING = {"CLAUDECODE_CONFIG_STORAGE_CLASS", "CLAUDECODE_WORKSPACE_STORAGE_CLASS",
            "DB_STORAGE_CLASS", "DEFAULT_STORAGE_CLASS"}
UNMOVED = ("DB_STORAGE_CLASS", "DEFAULT_STORAGE_CLASS", "LOCAL_PATH_IS_DEFAULT",
           "NAS_IS_DEFAULT", "LONGHORN_IS_DEFAULT", "CLAUDECODE_CONFIG_STORAGE_CLASS")


def need(tool: str) -> str:
    path = shutil.which(tool)
    if not path:
        # Not a skip: a skipped test reads as covered.
        raise AssertionError(f"{tool} not on PATH — this test cannot measure without it")
    return path


def fixture(name: str) -> tuple[dict, list]:
    for n, cfg, nodes in ctr.FIXTURES:
        if n == name:
            return dict(cfg), list(nodes)
    raise AssertionError(f"fixture {name!r} is gone from check-tenant-render.py")


def keys(body: bytes) -> dict[str, str]:
    """Top-level stringData keys of the rendered (unencrypted) cluster-secrets."""
    out = {}
    for line in body.decode().splitlines():
        m = re.match(r'^  ([A-Z][A-Z0-9_]*): ["\']?(.*?)["\']?$', line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


class StorageClassOverrides(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need("makejinja"), need("cue"), need("age-keygen")
        cls._tmp = tempfile.TemporaryDirectory(prefix="sc-overrides-test.")
        key = Path(cls._tmp.name) / "age.key"
        proc = subprocess.run([need("age-keygen"), "-o", str(key)],
                              capture_output=True, text=True)
        if proc.returncode != 0:
            raise AssertionError(f"age-keygen failed: {proc.stderr.strip()}")
        cfg, nodes = fixture("full-omni-extras")   # NFS: the *_IS_DEFAULT keys render
        cls.cfg, cls.nodes = cfg, nodes
        cls.plain = keys(ctr.render(ROOT, cfg, nodes, key)[SECRETS])
        moved = dict(cfg, storage_class_overrides={"claudecode_db": "longhorn",
                                                   "chamber": "local-path"})
        cls.moved_cfg = moved
        cls.moved = keys(ctr.render(ROOT, moved, nodes, key)[SECRETS])

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def test_0_reader_sees_the_existing_keys(self):
        # Positive control for keys(): if it read nothing, test_1 would pass.
        self.assertTrue(EXISTING <= set(self.plain), sorted(self.plain))
        for k in ("NAS_IS_DEFAULT", "LONGHORN_IS_DEFAULT"):
            self.assertIn(k, self.plain, "fixture no longer renders the NFS selectors")

    def test_1_absent_renders_no_new_key(self):
        extra = {k for k in self.plain if k.endswith("_STORAGE_CLASS")} - EXISTING
        self.assertEqual(extra, set())

    def test_2_written_keys_render_exactly(self):
        extra = {k: v for k, v in self.moved.items()
                 if k.endswith("_STORAGE_CLASS") and k not in EXISTING}
        self.assertEqual(extra, {"CLAUDECODE_DB_STORAGE_CLASS": "longhorn",
                                 "CHAMBER_STORAGE_CLASS": "local-path"})

    def test_3_nothing_else_moves(self):
        for k in UNMOVED:
            with self.subTest(key=k):
                self.assertEqual(self.moved.get(k), self.plain.get(k))
        self.assertEqual(set(self.moved) - set(self.plain),
                         {"CLAUDECODE_DB_STORAGE_CLASS", "CHAMBER_STORAGE_CLASS"})

    def test_4_vet_accepts_and_refuses(self):
        self.assertIsNone(ctr.vet(ROOT, self.cfg, self.nodes), "base fixture no longer vets")
        self.assertIsNone(ctr.vet(ROOT, self.moved_cfg, self.nodes))
        for label, sco in (("misspelt key", {"chambr": "longhorn"}),
                           ("NAS class", {"chamber": "sc-nas"}),
                           ("empty class", {"mqtt": ""})):
            with self.subTest(case=label):
                err = ctr.vet(ROOT, dict(self.cfg, storage_class_overrides=sco), self.nodes)
                self.assertIsNotNone(err, f"{label} was accepted")

    def test_4b_jgx55_keys_render_their_own_names(self):
        # ferry133/jg-extras#55/#59: jg-extras reads OMNI_STORAGE_CLASS,
        # FREEPBX_MARIADB_STORAGE_CLASS and FACTORY_STORAGE_CLASS. The keys must vet AND render under
        # exactly those names, or the override reaches nothing.
        key = Path(self._tmp.name) / "age.key"
        cfg = dict(self.cfg, storage_class_overrides={"omni": "longhorn",
                                                      "freepbx_mariadb": "longhorn",
                                                      "factory": "longhorn"})
        self.assertIsNone(ctr.vet(ROOT, cfg, self.nodes))
        got = keys(ctr.render(ROOT, cfg, self.nodes, key)[SECRETS])
        self.assertEqual({k: v for k, v in got.items()
                          if k.endswith("_STORAGE_CLASS") and k not in EXISTING},
                         {"OMNI_STORAGE_CLASS": "longhorn",
                          "FREEPBX_MARIADB_STORAGE_CLASS": "longhorn",
                          "FACTORY_STORAGE_CLASS": "longhorn"})
        self.assertNotIn("FREEPBX_STORAGE_CLASS", got)

    def test_5_local_path_override_keeps_pinning_required(self):
        cfg, nodes = fixture("full-talos-private")   # three nodes, replicated
        cfg.pop("accept_node_pinning", None)
        cfg["db_storage_class"] = "longhorn"
        self.assertIsNone(ctr.vet(ROOT, cfg, nodes),
                          "control: longhorn everywhere should need no acknowledgement")
        pinned = dict(cfg, storage_class_overrides={"mqtt": "local-path"})
        err = ctr.vet(ROOT, pinned, nodes)
        self.assertIsNotNone(err, "an app on local-path did not require accept_node_pinning")
        self.assertIn("accept_node_pinning", err)
        self.assertIsNone(ctr.vet(ROOT, dict(pinned, accept_node_pinning=True), nodes))
        moved_up = dict(cfg, storage_class_overrides={"mqtt": "longhorn"})
        self.assertIsNone(ctr.vet(ROOT, moved_up, nodes),
                          "a longhorn override must not require the acknowledgement")



_ispec = importlib.util.spec_from_file_location(
    "check_template_integrity", ROOT / "scripts" / "check-template-integrity.py")
cti = importlib.util.module_from_spec(_ispec)
_ispec.loader.exec_module(cti)


class InstallableGuard(unittest.TestCase):
    """check-template-integrity's "db_storage_class is installable" reads the
    overrides too: an app's claim on longhorn without Longhorn sits Pending
    exactly like the shared tier's would (FO3 [441ae9] on jg-extras#49)."""

    def run_on(self, text: str) -> tuple[list[str], list[str]]:
        with tempfile.TemporaryDirectory(prefix="sc-installable.") as tmp:
            (Path(tmp) / "cluster.yaml").write_text(text)
            return cti.check_db_storage_class(Path(tmp))

    NFS = 'storage_backend: "nfs"\n'

    def test_0_control_no_overrides(self):
        self.assertEqual(self.run_on(self.NFS), ([], []))

    def test_1_override_without_longhorn_is_refused(self):
        for label, body in (
                ("block", "storage_class_overrides:\n  mqtt: longhorn\n"),
                ("quoted, trailing comment",
                 'storage_class_overrides:   # moving one\n  chamber: "local-path"\n'
                 '  mqtt: "longhorn"   # this one\n'),
                ("flow", "storage_class_overrides: {chamber: local-path, mqtt: longhorn}\n")):
            with self.subTest(shape=label):
                problems, _ = self.run_on(self.NFS + body)
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("storage_class_overrides.mqtt", problems[0])
                self.assertNotIn("chamber", problems[0])

    def test_2_override_with_longhorn_passes(self):
        body = "replicated_storage: true\nstorage_class_overrides:\n  mqtt: longhorn\n"
        self.assertEqual(self.run_on(self.NFS + body), ([], []))

    def test_3_local_path_override_needs_nothing(self):
        body = "storage_class_overrides:\n  mqtt: local-path\n"
        self.assertEqual(self.run_on(self.NFS + body), ([], []))

    def test_4_shared_tier_wording_unchanged(self):
        problems, _ = self.run_on(self.NFS + 'db_storage_class: "longhorn"\n')
        self.assertEqual(len(problems), 1, problems)
        self.assertTrue(problems[0].startswith('db_storage_class is "longhorn" but'), problems[0])

    def test_5_unreadable_shape_is_not_empty(self):
        # Both branches of the reader: a child it cannot parse, and a value on
        # the key's own line that is not a one-line {mapping}.
        for label, body in (("list child", "storage_class_overrides:\n  - mqtt\n"),
                            ("scalar value", "storage_class_overrides: longhorn\n")):
            with self.subTest(shape=label):
                problems, warnings = self.run_on(self.NFS + body)
                self.assertEqual(problems, [])
                self.assertEqual(len(warnings), 1, warnings)
                self.assertIn("not determined", warnings[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
