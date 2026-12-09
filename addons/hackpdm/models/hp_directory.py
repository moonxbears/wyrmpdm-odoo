from __future__ import annotations

import logging

from odoo import api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError

from . import hp_guard

_logger = logging.getLogger(__name__)


class hp_directory(models.Model):
    _name = "hp.directory"
    _description = "directory"
    _parent_name = "parent_id"
    _parent_store = True
    _rec_name = "complete_name"
    _order = "complete_name"
    _inherit = "hp.common.model"
    _sql_constraints = [
        ("child_name_uniq", "unique (parent_id, name)", "Child directory names must be unique")
    ]

    name = fields.Char(required=True, string="directory name")
    parent_path = fields.Char(index=True, unaccent=False)
    complete_name = fields.Char(string="complete name", compute="_compute_complete_name", recursive=True, store=True)
    full_path = fields.Char(string="full path", compute="_compute_complete_name", recursive=True, store=True)
    sandboxed = fields.Boolean(string="sandboxed")
    deleted = fields.Boolean(default=False, string="deleted")
    parent_id = fields.Many2one(comodel_name="hp.directory", string="parent directory")
    default_cat = fields.Many2one(comodel_name="hp.category", string="default category")
    child_ids = fields.One2many(comodel_name="hp.directory", inverse_name="parent_id", string="child directories")
    entry_ids = fields.One2many(comodel_name="hp.entry", inverse_name="dir_id", string="entries")

    def init(self):
        hp_guard.create_case_insensitive_unique_index(
            self.env.cr, self._table, "hp_directory_parent_name_ci_uniq", "parent_id"
        )

    @api.constrains("name")
    def _check_name_path_safe(self):
        for directory in self:
            hp_guard.check_name(directory.name, "folder")

    @api.constrains("parent_id")
    def _check_parent_recursion(self):
        if not self._check_recursion():
            raise ValidationError("Error! You cannot create recursive directories.")

    def _deleted_ancestor(self, excluded_ids=()):
        """Return the first deleted directory among self and its ancestors not in excluded_ids."""
        cur = self
        seen = set()
        while cur and cur.id not in seen:
            seen.add(cur.id)
            if cur.deleted and cur.id not in excluded_ids:
                return cur
            cur = cur.parent_id
        return self.browse()

    def _is_sandboxed_in_hierarchy(self):
        """Return True if self or any ancestor directory is marked sandboxed."""
        cur = self
        seen = set()
        while cur and cur.id not in seen:
            seen.add(cur.id)
            if cur.sandboxed:
                return True
            cur = cur.parent_id
        return False

    def _validate_active_dir(
        self, dir_id, *, required=True, label="Directory",
        missing_msg=None, invalid_msg=None, not_found_msg=None, deleted_msg=None,
    ):
        if dir_id is False or dir_id is None:
            if required:
                raise UserError(missing_msg or f"{label} is required.")
            return self.browse()
        dir_rec = hp_guard.require_record(
            self.env, "hp.directory", dir_id,
            invalid_msg=invalid_msg or f"Invalid {label.lower()} ID {dir_id!r}.",
            not_found_msg=not_found_msg or f"{label} with ID {dir_id} does not exist.",
        )
        deleted = dir_rec._deleted_ancestor()
        if deleted:
            msg = (
                deleted_msg(deleted.complete_name)
                if deleted_msg
                else f"{label} '{deleted.complete_name}' has been deleted."
            )
            raise UserError(msg)
        return dir_rec

    def _validate_parent_id(self, parent_id, required=True):
        return self._validate_active_dir(
            parent_id, required=required, label="Parent directory",
            missing_msg="A directory must belong to an existing parent directory (parent_id is required).",
        )

    @api.model_create_multi
    def create(self, vals_list):
        is_admin = hp_guard.is_pdm_admin(self.env)
        for vals in vals_list:
            hp_guard.require_dict(vals, "Directory")
            hp_guard.require_str(vals.get("name"), "folder")
            if is_admin:
                if hp_guard.has_val(vals, "parent_id"):
                    self._validate_parent_id(vals["parent_id"], required=False)
            else:
                self._validate_parent_id(vals.get("parent_id"), required=True)
                if vals.get("deleted"):
                    raise UserError("Directories cannot be created already deleted.")
        return super().create(vals_list)

    def _require_pdm_user(self, action_desc):
        if not (self.env.su or self.env.user.has_group("hackpdm.group_pdm_user")):
            raise AccessError(f"Only HackPDM engineers or administrators can {action_desc}.")

    def _resolve_target_dirs(self, dir_ids, *, action, allow_root=True, root_verb=None, sudo=False):
        cleaned = hp_guard.clean_id_list(
            dir_ids,
            allow_empty=False,
            allow_none=False,
            error_msg=f"{action} expects positive integer directory id(s), got {dir_ids!r}",
        )
        unique_ids = list(dict.fromkeys(cleaned))
        if not sudo:
            self.env["hp.directory"].check_access_rights("read")
            model = self.env["hp.directory"]
        else:
            model = self.sudo().with_context(active_test=False)
        records = model.browse(unique_ids).exists()
        if len(records) != len(unique_ids):
            found = set(records.ids)
            missing = next(did for did in unique_ids if did not in found)
            raise UserError(f"Directory with ID {missing} does not exist.")
        if not sudo:
            records.check_access_rule("read")
        if not allow_root:
            verb = root_verb or action.replace("_", " ")
            for rec in records:
                if not rec.parent_id:
                    raise UserError(f"Cannot {verb} root directory '{rec.name}'.")
        return records

    def _subtree_dir_depths(self, root_ids):
        """Return [(id, max_depth, deleted), ...] for root_ids and all descendants, deepest-first."""
        if not root_ids:
            return []
        self.env["hp.directory"].flush_model(["parent_id", "deleted"])
        self.env.cr.execute(
            """
            WITH RECURSIVE subdirs (id, depth, path) AS (
                SELECT id, 0, ARRAY[id]
                FROM hp_directory
                WHERE id = ANY(%s)
            UNION ALL
                SELECT d.id, s.depth + 1, s.path || d.id
                FROM hp_directory d
                JOIN subdirs s ON d.parent_id = s.id
                WHERE NOT (d.id = ANY(s.path))
            )
            SELECT d.id, MAX(s.depth) AS max_depth, COALESCE(d.deleted, false) AS deleted
            FROM subdirs s
            JOIN hp_directory d ON d.id = s.id
            GROUP BY d.id, d.deleted
            ORDER BY max_depth DESC, d.id DESC
            """,
            (list(root_ids),),
        )
        return [(row[0], row[1], bool(row[2])) for row in self.env.cr.fetchall()]

    def _subtree_entry_ids(self, dir_ids, *, include_deleted=False):
        """Return sorted hp.entry IDs belonging to any directory in dir_ids."""
        if not dir_ids:
            return []
        self.env["hp.entry"].flush_model(["dir_id", "deleted"])
        deleted_clause = "" if include_deleted else " AND COALESCE(deleted, false) = false"
        self.env.cr.execute(
            f"SELECT id FROM hp_entry WHERE dir_id = ANY(%s){deleted_clause} ORDER BY id",
            (list(dir_ids),),
        )
        return [row[0] for row in self.env.cr.fetchall()]

    def _cascade_soft_delete_subdirs(self):
        root_set = set(self.ids)
        child_ids = [
            did for did, _depth, is_del in self._subtree_dir_depths(self.ids)
            if did not in root_set and not is_del
        ]
        if child_ids:
            self.env["hp.directory"].sudo().with_context(_cascading_dir_delete=True).browse(child_ids).write(
                {"deleted": True}
            )

    def _cascade_restore_subdirs(self):
        root_set = set(self.ids)
        child_ids = [
            did for did, _depth, is_del in self._subtree_dir_depths(self.ids)
            if did not in root_set and is_del
        ]
        if child_ids:
            self.env["hp.directory"].sudo().with_context(_cascading_dir_restore=True).browse(child_ids).write(
                {"deleted": False}
            )
        return child_ids

    def write(self, vals):
        is_admin = hp_guard.is_pdm_admin(self.env)
        if "name" in vals:
            hp_guard.require_str(vals["name"], "folder")
        if "parent_id" in vals:
            self._validate_parent_id(vals["parent_id"], required=not is_admin)
        elif "deleted" in vals and not vals["deleted"]:
            restoring_set = set(self.ids)
            for rec in self:
                if rec.parent_id:
                    deleted_anc = rec.parent_id._deleted_ancestor(excluded_ids=restoring_set)
                    if deleted_anc:
                        raise UserError(f"Parent directory '{deleted_anc.complete_name}' has been deleted.")
        restoring_ids = self.filtered("deleted").ids if ("deleted" in vals and not vals["deleted"]) else []
        res = super().write(vals)
        if vals.get("deleted") and self.ids and not self.env.context.get("_cascading_dir_delete"):
            self._cascade_soft_delete_subdirs()
        if (
            restoring_ids
            and not self.env.context.get("_cascading_dir_restore")
            and not self.env.context.get("_skip_cascade_dir_restore")
        ):
            self.browse(restoring_ids)._cascade_restore_subdirs()
        return res

    @api.model
    def logical_delete(self, dir_ids):
        """Soft-delete directories and all active subtree directories and entries."""
        self._require_pdm_user("delete directories")
        self.env["hp.entry"].check_access_rights("write")
        records = self._resolve_target_dirs(
            dir_ids, action="logical_delete", allow_root=False, root_verb="delete",
        )
        rows = self._subtree_dir_depths(records.ids)
        subtree_dir_ids = [did for did, _depth, _is_del in rows]
        active_dir_ids = sorted(did for did, _depth, is_del in rows if not is_del)
        active_entry_ids = self._subtree_entry_ids(subtree_dir_ids, include_deleted=False)
        entries = self.env["hp.entry"].sudo().browse(active_entry_ids) if active_entry_ids else self.env["hp.entry"]
        if not hp_guard.is_pdm_admin(self.env):
            if active_entry_ids:
                self.env["hp.entry"].browse(active_entry_ids).check_access_rule("write")
            uid = self.env.uid
            for entry in entries:
                hp_guard.check_checkout_holder(uid, entry.checkout_user, entry.name)
                if entry.release_ids:
                    raise UserError(f"Cannot delete '{entry.name}' because it has released versions.")
        if entries:
            entries.write({"deleted": True})
        if active_dir_ids:
            self.env["hp.directory"].sudo().with_context(_cascading_dir_delete=True).browse(active_dir_ids).write(
                {"deleted": True}
            )
        _logger.info(
            "PDM directory logical delete: uid=%s dirs=%s entries=%s",
            self.env.uid, active_dir_ids, active_entry_ids,
        )
        return {
            "deleted_dir_ids": active_dir_ids,
            "deleted_entry_ids": active_entry_ids,
        }

    @api.model
    def restore(self, dir_ids, recursive=True):
        """Restore deleted directories (and optionally deleted descendants) for engineers and admins."""
        self._require_pdm_user("restore directories")
        if not isinstance(recursive, bool):
            raise UserError("restore: recursive must be a boolean.")
        records = self._resolve_target_dirs(dir_ids, action="restore", allow_root=True)
        if recursive:
            rows = self._subtree_dir_depths(records.ids)
            restored_ids = sorted(did for did, _depth, is_del in rows if is_del)
        else:
            restored_ids = sorted(records.filtered("deleted").ids)
        restoring_set = set(restored_ids)
        for rec in records:
            if rec.parent_id:
                deleted_anc = rec.parent_id._deleted_ancestor(excluded_ids=restoring_set)
                if deleted_anc:
                    raise UserError(f"Parent directory '{deleted_anc.complete_name}' has been deleted.")
        if restored_ids:
            self.env["hp.directory"].sudo().with_context(_cascading_dir_restore=True).browse(restored_ids).write(
                {"deleted": False}
            )
        _logger.info(
            "PDM directory restore: uid=%s dirs=%s recursive=%s",
            self.env.uid, restored_ids, recursive,
        )
        return {"restored_dir_ids": restored_ids}

    @api.model
    def permanent_delete(self, dir_ids, force_released=False):
        """Permanently delete directories and all subtree entries/versions/releases (admin only)."""
        hp_guard.require_admin(self.env, "permanent_delete")
        if not isinstance(force_released, bool):
            raise UserError("permanent_delete: force_released must be a boolean.")
        records = self._resolve_target_dirs(
            dir_ids,
            action="permanent_delete",
            allow_root=False,
            root_verb="permanently delete",
            sudo=True,
        )
        rows = self._subtree_dir_depths(records.ids)
        subtree_dir_ids = [did for did, _depth, _is_del in rows]
        entry_ids = self._subtree_entry_ids(subtree_dir_ids, include_deleted=True)
        if entry_ids:
            self.env["hp.entry"].permanent_delete(entry_ids, force_released=force_released)
        by_depth: dict[int, list[int]] = {}
        for did, depth, _is_del in rows:
            by_depth.setdefault(depth, []).append(did)
        Directory = self.sudo().with_context(active_test=False)
        for depth in sorted(by_depth, reverse=True):
            Directory.browse(by_depth[depth]).unlink()
        deleted_dir_ids = sorted(subtree_dir_ids)
        _logger.info(
            "PDM directory permanent delete: uid=%s dirs=%s entries=%s",
            self.env.uid, deleted_dir_ids, entry_ids,
        )
        return {
            "deleted_dir_ids": deleted_dir_ids,
            "deleted_entry_ids": entry_ids,
        }

    @api.depends("name", "parent_id", "parent_id.complete_name")
    def _compute_complete_name(self):
        for directory in self:
            if directory.parent_id:
                directory.complete_name = f"{directory.parent_id.complete_name} / {directory.name}"
                directory.full_path = f'{directory.parent_id.complete_name}/"{directory.name}"'
            else:
                directory.complete_name = directory.name
                directory.full_path = directory.name

    @api.model
    def _get_entry_dict(self, directory, withDetails, showInactive=False):
        child_entries = {}
        for entry in directory.entry_ids:
            if not showInactive and entry.deleted:
                continue
            latest = entry.latest_version_id
            info = {
                "id": entry.id,
                "checkout": entry.checkout_user.id or 0,
                "category": entry.cat_id.name,
                "fullname": f"{directory.complete_name} / {entry.name}",
                "size": entry.latest_file_size,
                "latest": latest.id,
                "release": entry.latest_release_id.id,
                "latest_checksum": latest.checksum,
                "latest_date": latest.file_modify_stamp,
                "deleted": entry.deleted,
            }
            if withDetails:
                info["type"] = entry.type_id.file_ext
            child_entries[entry.name] = info
        return child_entries

    @api.model
    def _build_directory_tree(self, root, with_entries: bool):
        rows = self.search(
            [("id", "child_of", root.id), ("deleted", "=", False)], order="id"
        ).read(["name", "parent_id"], load=None)
        by_id = {row["id"]: row for row in rows}
        if root.id not in by_id:
            return {}
        children_by_parent: dict[int, list[dict]] = {}
        for row in rows:
            parent = row["parent_id"]
            parent_id = parent[0] if isinstance(parent, (list, tuple)) else parent
            if parent_id:
                children_by_parent.setdefault(parent_id, []).append(row)

        nodes: dict[int, dict] = {}

        def _assemble(dir_id: int) -> dict:
            node = {"id": dir_id, "name": by_id[dir_id]["name"], "directories": {}, "entries": {}}
            nodes[dir_id] = node
            for child in children_by_parent.get(dir_id, ()):
                if child["id"] not in nodes:
                    node["directories"][child["name"]] = _assemble(child["id"])
            return node

        tree = _assemble(root.id)
        if with_entries:
            for d in self.browse(list(nodes)):
                nodes[d.id]["entries"] = self._get_entry_dict(d, False)
        return tree

    def _browse_readable_dir(self, dir_id, *, allow_deleted=False, check_entries=False):
        self.env["hp.directory"].check_access_rights("read")
        if check_entries:
            self.env["hp.entry"].check_access_rights("read")
        record = self.env["hp.directory"].browse(dir_id).exists()
        if not record:
            return self.browse()
        record.check_access_rule("read")
        return record if (allow_deleted or not record.deleted) else self.browse()

    @api.model
    def get_children_directories_by_id(self, value, withEntries):
        """Return a folder and its active subtree as a nested dictionary."""
        hp_guard.require_int(value, f"get_children_directories_by_id expects a directory id, got {value!r}")
        record = self._browse_readable_dir(value)
        return self._build_directory_tree(record, bool(withEntries)) if record else {}

    @api.model
    def get_entries(self, value):
        """List files directly in [directory_id, show_deleted], keyed by file name."""
        if not isinstance(value, (list, tuple)) or len(value) < 2 or not hp_guard.is_pos_int(value[0]):
            raise UserError(f"get_entries expects [directory_id, show_deleted], got {value!r}")
        show_inactive = bool(value[1])
        record = self._browse_readable_dir(value[0], allow_deleted=show_inactive, check_entries=True)
        return self._get_entry_dict(record, True, show_inactive) if record else {}

    @api.model
    def get_all_entry_ids(self, value, withDeleted=False, withSubEntries=True):
        """Return entry ids in a folder, optionally walking sub-folders via parent_id SQL."""
        self.env["hp.directory"].check_access_rights("read")
        self.env["hp.entry"].check_access_rights("read")
        if value is False or value is None or (isinstance(value, int) and not isinstance(value, bool) and value == 0):
            return []
        hp_guard.require_int(value, f"get_all_entry_ids expects a directory id, got {value!r}")
        if not self._browse_readable_dir(value, allow_deleted=bool(withDeleted), check_entries=True):
            return []

        self.env.flush_all()
        if withSubEntries:
            root_live = "" if withDeleted else " AND COALESCE(deleted, false) = false"
            sub_live = "" if withDeleted else " WHERE COALESCE(d.deleted, false) = false"
            entry_live = "" if withDeleted else " WHERE COALESCE(e.deleted, false) = false"
            query = f"""
                WITH RECURSIVE subdirs (id) AS (
                    SELECT id FROM hp_directory WHERE id = %s{root_live}
                UNION
                    SELECT d.id FROM hp_directory d JOIN subdirs s ON d.parent_id = s.id{sub_live}
                )
                SELECT e.id FROM hp_entry e JOIN subdirs s ON e.dir_id = s.id{entry_live}
            """
        else:
            entry_live = "" if withDeleted else " AND COALESCE(deleted, false) = false"
            query = f"SELECT id FROM hp_entry WHERE dir_id = %s{entry_live}"
        self.env.cr.execute(query, (value,))
        return [row[0] for row in self.env.cr.fetchall()]

    @api.model
    def _recurse_directories_finding(self, directory, paths: list[str], index: int, directories: list, _seen: set[int] | None = None):
        _seen = set() if _seen is None else _seen
        if directory.id in _seen:
            return {"index": index, "dir_id": directory.id, "known": directories}
        _seen.add(directory.id)
        directories.append(directory.id)
        if index < len(paths) - 1:
            wanted = paths[index + 1]
            children = directory.child_ids.filtered(lambda d: not d.deleted)
            match = (
                children.filtered(lambda d: d.name == wanted)[:1]
                or children.filtered(lambda d: (d.name or "").casefold() == (wanted or "").casefold())[:1]
            )
            if match:
                return self._recurse_directories_finding(match, paths, index + 1, directories, _seen)
        return {"index": index, "dir_id": directory.id, "known": directories}

    @api.model
    def last_available_directory(self, paths):
        """Walk a folder path from root and report the deepest existing folder and path ids."""
        self.env["hp.directory"].check_access_rights("read")
        if paths and isinstance(paths, (list, tuple)) and isinstance(paths[0], (list, tuple)):
            paths = list(paths[0])
        elif isinstance(paths, (list, tuple)):
            paths = list(paths)
        else:
            raise UserError("Expected a path of folder names.")
        if not paths or not all(isinstance(p, str) and p for p in paths):
            raise UserError("Expected a path of folder names, got an empty one.")
        paths[0] = "root"

        Directory = self.env["hp.directory"]
        id1 = Directory.browse(1).exists()
        if id1 and not id1.deleted and not id1.parent_id and (id1.name or "").lower() == "root":
            root = id1
        else:
            root = Directory.search(
                [("parent_id", "=", False), ("name", "=ilike", "root"), ("deleted", "=", False)],
                limit=1,
            )
        if not root or root.deleted:
            raise UserError("Vault root directory is missing or deleted.")
        root.check_access_rule("read")
        return self._recurse_directories_finding(root, paths, 0, [])
