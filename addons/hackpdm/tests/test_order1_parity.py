"""Order 1 legacy parity & hardening server tests: run with
odoo -d <db> -i hackpdm --test-enable --test-tags /hackpdm --stop-after-init"""
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests import tagged

from .common import HackpdmCase, TINY_PNG_B64


@tagged("post_install", "-at_install")
class TestOrder1Parity(HackpdmCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.alice = cls._create_user("Alice Order1", "hp_o1_alice")
        cls.viewer = cls._create_viewer("hp_o1_viewer", "Viewer Order1")
        cls.pdm_admin = cls._create_pdm_admin("hp_o1_admin", "PDM Admin Order1")
        cls.node = cls.env["hp.node"].create({"name": "hp-order1-node"})
        cls.folder = cls._make_dir("hp_order1_tests")
        cls.txt_type = (
            cls.env["hp.type"].search([("file_ext", "=ilike", "txt")], limit=1)
            or cls.env["hp.type"].create({"file_ext": "txt", "description": "Text"})
        )
        cls.asm_type = (
            cls.env["hp.type"].search([("file_ext", "=ilike", "sldasm")], limit=1)
            or cls.env["hp.type"].create({"file_ext": "sldasm", "description": "Assembly"})
        )
        cls.prt_type = (
            cls.env["hp.type"].search([("file_ext", "=ilike", "sldprt")], limit=1)
            or cls.env["hp.type"].create({"file_ext": "sldprt", "description": "Part"})
        )

    # --- P0-1: hp.directory.restore & cascade symmetry ----------------------

    def test_directory_restore_rpc_and_acls(self):
        parent_dir = self._make_dir("o1_restore_parent", parent=self.folder)
        child_dir = self._make_dir("o1_restore_child", parent=parent_dir)
        grandchild_dir = self._make_dir("o1_restore_grand", parent=child_dir)

        parent_dir.write({"deleted": True})
        self._next_rpc()
        self.assertTrue(all(d.deleted for d in (parent_dir, child_dir, grandchild_dir)))

        # Viewer cannot restore directories; engineer still cannot write hp.directory directly.
        with self.assertRaises(AccessError):
            self._model("hp.directory", self.viewer).restore([parent_dir.id])
        with self.assertRaises(AccessError):
            parent_dir.with_user(self.alice).write({"name": "renamed_by_user"})

        # Restoring a child while its parent is still deleted is rejected.
        with self.assertRaises(UserError):
            self._model("hp.directory", self.alice).restore([child_dir.id])

        # Engineer restores parent recursively -> child & grandchild restored.
        res = self._model("hp.directory", self.alice).restore([parent_dir.id], recursive=True)
        self._next_rpc()
        self.assertEqual(
            set(res["restored_dir_ids"]),
            {parent_dir.id, child_dir.id, grandchild_dir.id},
        )
        self.assertFalse(any(d.deleted for d in (parent_dir, child_dir, grandchild_dir)))

    # --- P0-6 & P1-4 / #6 C: stored latest_* search & missing blob ----------

    def test_latest_version_and_latest_release_searchable(self):
        entry, ver = self._make_file("searchable_rel.txt", b"v1", user=self.alice, node=self.node)
        review = self.env["hp.release.review"].create({"review_release_version_id": ver.id})
        self.env["hp.release.review"].reviewer_decision(review.id, True, "ship")
        self._next_rpc()

        found_ver = self.env["hp.entry"].search([("id", "=", entry.id), ("latest_version_id", "!=", False)])
        found_rel = self.env["hp.entry"].search([("id", "=", entry.id), ("latest_release_id", "!=", False)])
        self.assertEqual(found_ver, entry)
        self.assertEqual(found_rel, entry)

    def test_read_contents_missing_blob_raises_user_error(self):
        _, ver = self._make_file("missing_blob.txt", b"hello", user=self.alice, node=self.node)
        att = ver.attachment_id
        self.env.cr.execute("UPDATE ir_attachment SET store_fname = %s WHERE id = %s", ("zz/missing_o1_blob", att.id))
        att.invalidate_recordset()
        with self.assertRaises(UserError):
            self._model("hp.version", self.alice).read_contents(ver.id)

    # --- P1-3: restrict_properties=False & prop_type validation -----------

    def test_unrestricted_properties_autocreate_and_type_validation(self):
        restrict_props = self.env.ref("hackpdm.hp_settings_restrict_properties")
        orig = restrict_props.bool_value
        restrict_props.write({"bool_value": False})
        try:
            commit = self._commit(self.alice)
            _, vrow = self._stage_new_file(self.alice, commit, "dyn_prop.txt", data=b"props")
            self._stage(self.alice, commit, "hp.version.property", {
                "version_id": vrow.id,
                "prop_name": "Order1DynamicProp",
                "text_value": "alu-6061",
            })
            self._assert_commit_ok(self._run_commit(self.alice, commit))

            entry = self._find_entry("dyn_prop.txt")
            vprops = entry.latest_version_id.version_property_ids
            self.assertEqual(len(vprops), 1)
            self.assertEqual(vprops.prop_name, "Order1DynamicProp")
            self.assertEqual(vprops.text_value, "alu-6061")

            # Mismatched prop_type value must fail cleanly.
            num_prop = self.env["hp.property"].create({"name": "Order1Mass", "prop_type": "number", "active": True})
            bad_commit = self._commit(self.alice)
            _, bvrow = self._stage_new_file(self.alice, bad_commit, "bad_prop_type.txt", data=b"bad")
            self._stage(self.alice, bad_commit, "hp.version.property", {
                "version_id": bvrow.id,
                "prop_id": num_prop.id,
                "text_value": "not-a-number",
            })
            self._assert_commit_err(self._run_commit(self.alice, bad_commit), "number")
        finally:
            restrict_props.write({"bool_value": orig})

    # --- P1-5: release immutability -----------------------------------------

    def test_released_version_and_entry_immutability(self):
        entry, ver = self._make_file("immutable_rel.txt", b"rel-data", user=self.alice, node=self.node)
        review = self.env["hp.release.review"].create({"review_release_version_id": ver.id})
        self.env["hp.release.review"].reviewer_decision(review.id, True, "lock it")
        self._next_rpc()

        with self.assertRaises(UserError):
            ver.unlink()
        with self.assertRaises(UserError):
            ver.with_user(self.alice).write({"preview_image": TINY_PNG_B64})
        for vals in ({"deleted": True}, {"name": "renamed_rel.txt"}, {"dir_id": self.folder.id}):
            with self.assertRaises(UserError):
                entry.with_user(self.alice).write(vals)
        with self.assertRaises(UserError):
            self._model("hp.entry", self.pdm_admin).permanent_delete([entry.id])

        self.assertTrue(self._model("hp.entry", self.pdm_admin).permanent_delete([entry.id], force_released=True))
        self.assertFalse(entry.exists())

    # --- P1-7 & P1-15: type_regex, type_id mismatch, cycle, version, admin ---

    def test_type_regex_and_type_id_validation(self):
        regex_type = self.env["hp.type"].create({
            "file_ext": "prt",
            "type_regex": r"\.prt\.\d+$",
            "description": "Creo multi-part version",
        })
        ent = self._make_entry("housing.prt.25", user=self.alice, type_id=regex_type.id)
        self.assertEqual(ent.type_id, regex_type)

        with self.assertRaises(UserError):
            self._make_entry("wrong_type.txt", user=self.alice, type_id=regex_type.id)

    def test_directory_cycle_version_contents_and_admin_models(self):
        d1 = self._make_dir("cycle_a", parent=self.folder)
        d2 = self._make_dir("cycle_b", parent=d1)
        with self.assertRaises(ValidationError):
            d1.write({"parent_id": d2.id})

        ent_empty = self._make_entry("need_bytes.txt", user=self.alice)
        with self.assertRaises(UserError):
            self._make_version(ent_empty, data=None, user=self.alice, node=self.node)

        for model_name, cvals in (
            ("hp.settings", {"name": "o1_rogue", "type": "bool"}),
            ("hp.entry.name.filter", {"name_proto": "*.bad", "name_regex": r"\.bad$"}),
        ):
            with self.assertRaises(AccessError):
                self._model(model_name, self.alice).create(cvals)

    # --- P1-13: atomic staged directory creation ----------------------------

    def test_atomic_staged_directory_commit(self):
        commit = self._commit(self.alice, name="Atomic subdir commit")
        d_parent = self._stage(self.alice, commit, "hp.directory", {
            "name": "StagedParent",
            "parent_id": self.folder.id,
        })
        d_child = self._stage(self.alice, commit, "hp.directory", {
            "name": "StagedChild",
            "parent_id": d_parent.id,
            "__internal__staged_parent": True,
        })
        e_row = self._stage(self.alice, commit, "hp.entry", {
            "name": "staged_file.txt",
            "deleted": False,
            "dir_id": d_child.id,
            "__internal__staged_dir": True,
            "type_id": self.txt_type.id,
        })
        self._stage(self.alice, commit, "hp.version", {
            "name": "staged_file.txt",
            "entry_id": e_row.id,
            "node_id": self.node.id,
            "file_contents": "aGVsbG8=",
        })
        self._assert_commit_ok(self._run_commit(self.alice, commit))

        created_child = self.env["hp.directory"].search([("name", "=", "StagedChild")], limit=1)
        self.assertTrue(created_child)
        self.assertEqual(created_child.parent_id.name, "StagedParent")
        created_entry = self._find_entry("staged_file.txt", folder=created_child)
        self.assertTrue(created_entry.latest_version_id)

    # --- #11 A & P1-15: sandboxed isolation & deleted-dir dep check ----------

    def test_sandbox_isolation_and_deleted_parent_dep_guard(self):
        prod_dir = self._make_dir("o1_prod", parent=self.folder, sandboxed=False)
        sbox_dir = self._make_dir("o1_sandbox", parent=self.folder, sandboxed=True)
        self._make_file("sbox_part.sldprt", b"part", folder=sbox_dir, user=self.alice, node=self.node)

        iso_setting = self.env.ref("hackpdm.hp_settings_enforce_sandbox_isolation")
        orig_iso = iso_setting.bool_value
        iso_setting.write({"bool_value": True})
        try:
            # Non-sandboxed assembly referencing sandboxed part must fail.
            c1 = self._commit(self.alice)
            e1, v1 = self._stage_new_file(
                self.alice, c1, "prod_asm.sldasm", folder=prod_dir, data=b"asm",
                entry_extra={"type_id": self.asm_type.id},
            )
            self._stage(self.alice, c1, "hp.version.relationship", {
                "windows_complete_name": f"{sbox_dir.complete_name}\\sbox_part.sldprt",
                "version": {"name": "prod_asm.sldasm", "entry_id": e1.id, "version_staged_id": v1.id},
            })
            self._assert_commit_err(self._run_commit(self.alice, c1), "sandboxed")

            # Sandboxed assembly referencing sandboxed part succeeds.
            c2 = self._commit(self.alice)
            e2, v2 = self._stage_new_file(
                self.alice, c2, "sbox_asm.sldasm", folder=sbox_dir, data=b"asm2",
                entry_extra={"type_id": self.asm_type.id},
            )
            self._stage(self.alice, c2, "hp.version.relationship", {
                "windows_complete_name": f"{sbox_dir.complete_name}\\sbox_part.sldprt",
                "version": {"name": "sbox_asm.sldasm", "entry_id": e2.id, "version_staged_id": v2.id},
            })
            self._assert_commit_ok(self._run_commit(self.alice, c2))
            self.assertEqual(len(self._find_entry("sbox_asm.sldasm", folder=sbox_dir).latest_version_id.child_ids), 1)
        finally:
            iso_setting.write({"bool_value": orig_iso})

        # Deleted ancestor directory hides dependency target from commit resolution.
        del_sub = self._make_dir("o1_del_dep_dir", parent=self.folder)
        self._make_file("ghost_part.sldprt", b"ghost", folder=del_sub, user=self.alice, node=self.node)
        del_sub.write({"deleted": True})
        self._next_rpc()

        c3 = self._commit(self.alice)
        e3, v3 = self._stage_new_file(
            self.alice, c3, "clean_asm.sldasm", folder=prod_dir, data=b"asm3",
            entry_extra={"type_id": self.asm_type.id},
        )
        rel_row = self._stage(self.alice, c3, "hp.version.relationship", {
            "windows_complete_name": f"{del_sub.complete_name}\\ghost_part.sldprt",
            "version": {"name": "clean_asm.sldasm", "entry_id": e3.id, "version_staged_id": v3.id},
        })
        self._assert_commit_ok(self._run_commit(self.alice, c3))
        self.assertFalse(self._find_entry("clean_asm.sldasm", folder=prod_dir).latest_version_id.child_ids)
        self.assertTrue(rel_row.payload.get("skipped"))
