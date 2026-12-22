"""Tests for grouped client error telemetry, chunked diagnostics bundles, RBAC, and retention GC."""
import hashlib
import io
import json
import os
import zipfile
from datetime import timedelta
from unittest.mock import patch

from odoo import fields
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tests import tagged

from ..models import hp_telemetry
from .common import HackpdmCase, b64


def _make_zip_bytes(entries=None):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in (entries or {"info.txt": b"hackpdm diagnostics"}).items():
            zf.writestr(name, content)
    return buf.getvalue()


def _fp(seed):
    return hashlib.sha256(str(seed).encode("utf-8")).hexdigest()


def _event(seed="err-1", **overrides):
    now_iso = fields.Datetime.now().isoformat() + "Z"
    ev = {
        "fingerprint": _fp(seed),
        "level": "error",
        "category": "sync",
        "client_version": "1.2.3",
        "exception_type": "InvalidOperationException",
        "message": "Something went wrong",
        "stack_trace": "at HackPDM.Core.Foo.Bar()\n",
        "count": 1,
        "first_seen_utc": now_iso,
        "last_seen_utc": now_iso,
        "correlation_id": "corr-1",
        "rid": "win-x64",
        "os_description": "Windows 11",
        "runtime_description": ".NET 10.0.3",
        "context": {"op": "commit"},
    }
    ev.update(overrides)
    return ev


@tagged("post_install", "-at_install")
class TestTelemetry(HackpdmCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.node_a = cls.env["hp.node"].create({"name": "tel-ws-a"})
        cls.node_b = cls.env["hp.node"].create({"name": "tel-ws-b"})
        cls.viewer = cls._create_viewer("tel_viewer", "Telemetry Viewer")
        cls.alice = cls._create_user("Alice", "tel_alice")
        cls.bob = cls._create_user("Bob", "tel_bob")
        cls.nopdm = cls._create_user("NoPDM", "tel_nopdm", "base.group_user")
        cls.pdm_admin = cls._create_pdm_admin("tel_admin", "Telemetry Admin")

    def _set_setting(self, name, *, char=None, boolean=None, integer=None):
        Settings = self.env["hp.settings"].sudo()
        rec = Settings.search([("name", "=", name)], limit=1)
        vals = {}
        if char is not None:
            vals = {"type": "char", "char_value": char}
        elif boolean is not None:
            vals = {"type": "bool", "bool_value": boolean}
        elif integer is not None:
            vals = {"type": "int", "int_value": integer}
        if rec:
            rec.write(vals)
        else:
            Settings.create({"name": name, **vals})

    def _upload_bundle(self, user, payload, filename="diag.zip", chunk_size=None, finish=True, **kwargs):
        Bundle = self._model("hp.diagnostics.bundle", user)
        sha256 = hashlib.sha256(payload).hexdigest()
        info = Bundle.bundle_begin(len(payload), sha256, filename, **kwargs)
        bid = info["id"]
        step = chunk_size or info["chunk_size"]
        offset = 0
        while offset < len(payload):
            chunk = payload[offset : offset + step]
            offset = Bundle.bundle_chunk(bid, offset, b64(chunk))
        result = Bundle.bundle_finish(bid) if finish else None
        return bid, info, result

    # ------------------------------------------------------------ policy modes

    def test_ingest_modes_off_crashes_only_and_errors(self):
        Group = self._model("hp.error.group", self.viewer)
        events = [
            _event("m-err", level="error"),
            _event("m-crit", level="critical"),
            _event("m-crash", level="crash"),
        ]

        self._set_setting("client_telemetry_mode", char="off")
        res = Group.ingest_batch(events, self.node_a.name)
        self._assert_items(res, {"accepted": 0, "dropped": 3, "disabled": True, "rate_limited": False, "mode": "off"})
        self.assertEqual(res["group_ids"], [])

        self._set_setting("client_telemetry_mode", char="crashes_only")
        res = Group.ingest_batch(events, self.node_a.name)
        self._assert_items(res, {"accepted": 1, "dropped": 2, "disabled": False, "rate_limited": False, "mode": "crashes_only"})
        self.assertEqual(len(res["group_ids"]), 1)
        self.assertEqual(self.env["hp.error.group"].browse(res["group_ids"][0]).level, "crash")

        self._set_setting("client_telemetry_mode", char="errors")
        res = Group.ingest_batch(events, self.node_a.name)
        self._assert_items(res, {"accepted": 3, "dropped": 0, "disabled": False, "rate_limited": False, "mode": "errors"})
        self.assertEqual(len(res["group_ids"]), 3)

    # ------------------------------------------------------------ grouping & state transitions

    def test_grouping_dedup_escalation_reopen_resolved_and_keep_ignored(self):
        self._set_setting("client_telemetry_mode", char="errors")
        fp = _fp("group-1")
        r1 = self._model("hp.error.group", self.viewer).ingest_batch(
            [_event("group-1", level="error", count=2)], self.node_a.name
        )
        r2 = self._model("hp.error.group", self.alice).ingest_batch(
            [_event("group-1", level="critical", count=3)], self.node_b.name
        )
        self.assertEqual(r1["group_ids"], r2["group_ids"])
        group = self.env["hp.error.group"].browse(r1["group_ids"][0])
        self._assert_attrs(group, {
            "occurrence_count": 5,
            "affected_user_count": 2,
            "affected_node_count": 2,
            "level": "critical",
            "state": "open",
        })

        # Resolved group reopens on new event
        group.with_user(self.pdm_admin).action_mark_resolved()
        self.assertEqual(group.state, "resolved")
        self.assertTrue(group.resolved_at)
        self._model("hp.error.group", self.alice).ingest_batch(
            [_event("group-1", level="error", count=1)], self.node_a.name
        )
        group.invalidate_recordset()
        self._assert_attrs(group, {"state": "open", "occurrence_count": 6, "level": "critical"})
        self.assertFalse(group.resolved_at)
        self.assertFalse(group.resolved_by)

        # Ignored group stays ignored but still increments counters
        group.with_user(self.pdm_admin).action_mark_ignored()
        self._model("hp.error.group", self.alice).ingest_batch(
            [_event("group-1", level="crash", count=4)], self.node_a.name
        )
        group.invalidate_recordset()
        self._assert_attrs(group, {"state": "ignored", "occurrence_count": 10, "level": "crash"})

        # Different client_version creates a separate group
        r3 = self._model("hp.error.group", self.alice).ingest_batch(
            [_event("group-1", client_version="1.2.4", count=1)], self.node_a.name
        )
        self.assertNotEqual(r3["group_ids"][0], group.id)
        self.assertEqual(self.env["hp.error.group"].search_count([("fingerprint", "=", fp)]), 2)

    def test_events_capped_at_50_per_group(self):
        self._set_setting("client_telemetry_mode", char="errors")
        Group = self._model("hp.error.group", self.alice)
        batch_1 = [_event("cap-1", correlation_id=f"c-{i}") for i in range(50)]
        batch_2 = [_event("cap-1", correlation_id=f"c-{50 + i}") for i in range(10)]
        res1 = Group.ingest_batch(batch_1, self.node_a.name)
        res2 = Group.ingest_batch(batch_2, self.node_a.name)
        self.assertEqual(res1["accepted"], 50)
        self.assertEqual(res2["accepted"], 10)
        group = self.env["hp.error.group"].browse(res1["group_ids"][0])
        self.assertEqual(group.occurrence_count, 60)
        self.assertEqual(len(group.event_ids), hp_telemetry.MAX_EVENTS_PER_GROUP)

    # ------------------------------------------------------------ validation & redaction

    def test_validation_and_secret_redaction(self):
        self._set_setting("client_telemetry_mode", char="errors")
        Group = self._model("hp.error.group", self.alice)

        self._assert_raises_all(UserError, (
            lambda: Group.ingest_batch([], False),
            lambda: Group.ingest_batch([_event(f"over-{i}") for i in range(51)], False),
            lambda: Group.ingest_batch([_event("huge", stack_trace="x" * (130 * 1024))], False),
        ))

        b64_blob = "A" * 96
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        dirty_msg = (
            f"password=supersecret token='tok123' api_key=ak_live_999 "
            f"Authorization: Bearer abcdef123456 https://alice:pass123@example.com/api "
            f"jwt={jwt} blob={b64_blob}"
        )
        res = Group.ingest_batch([
            _event("bad-fp", fingerprint="not-a-sha256"),
            _event("bad-fp-upper", fingerprint=_fp("upper").upper()),
            _event("bad-level", level="warning"),
            _event("bad-cat", category="   "),
            _event("bad-count", count=True),
            _event(
                "redact-me",
                message=dirty_msg,
                stack_trace=f"Header Bearer mysecrettokenvalue\n{dirty_msg}",
                context={"token": "secretval", "safe": "ok", "bad_num": 123},
            ),
        ], self.node_a.name)
        self._assert_items(res, {"accepted": 1, "dropped": 5})

        group = self.env["hp.error.group"].browse(res["group_ids"][0])
        ev = group.event_ids[0]
        for secret in ("supersecret", "tok123", "ak_live_999", "abcdef123456", "pass123", "mysecrettokenvalue", b64_blob, jwt, "secretval"):
            self.assertNotIn(secret, group.sample_message or "")
            self.assertNotIn(secret, ev.message or "")
            self.assertNotIn(secret, ev.stack_trace or "")
            self.assertNotIn(secret, ev.context_json or "")
        ctx = json.loads(ev.context_json)
        self.assertEqual(ctx["safe"], "ok")
        self.assertNotIn("bad_num", ctx)

    # ------------------------------------------------------------ rate limits

    def test_hourly_rate_limits(self):
        self._set_setting("client_telemetry_mode", char="errors")
        self._set_setting("client_diagnostics_upload_enabled", boolean=True)
        with patch.object(hp_telemetry, "MAX_EVENTS_PER_USER_HOUR", 3):
            res = self._model("hp.error.group", self.alice).ingest_batch(
                [_event(f"rl-{i}") for i in range(5)], self.node_a.name
            )
            self._assert_items(res, {"accepted": 3, "dropped": 2, "rate_limited": True})
            res2 = self._model("hp.error.group", self.alice).ingest_batch([_event("rl-extra")], self.node_a.name)
            self._assert_items(res2, {"accepted": 0, "dropped": 1, "rate_limited": True})

        payload = _make_zip_bytes()
        with patch.object(hp_telemetry, "MAX_BUNDLES_PER_USER_HOUR", 2):
            self._upload_bundle(self.alice, payload, filename="b1.zip", finish=False)
            self._upload_bundle(self.alice, payload, filename="b2.zip", finish=False)
            with self.assertRaises(UserError):
                self._upload_bundle(self.alice, payload, filename="b3.zip", finish=False)

    # ------------------------------------------------------------ RBAC

    def test_rbac_strict_admin_crud_and_viewer_rpc_access(self):
        self._set_setting("client_telemetry_mode", char="errors")
        self._set_setting("client_diagnostics_upload_enabled", boolean=True)

        # Non-PDM user cannot invoke telemetry RPCs
        with self.assertRaises(AccessError):
            self._model("hp.error.group", self.nopdm).ingest_batch([_event("no-pdm")], False)
        with self.assertRaises(AccessError):
            self._model("hp.diagnostics.bundle", self.nopdm).bundle_begin(10, "a" * 64, "a.zip")

        # Seed records via viewer RPC
        res = self._model("hp.error.group", self.viewer).ingest_batch([_event("rbac-1")], self.node_a.name)
        group = self.env["hp.error.group"].browse(res["group_ids"][0])
        event = group.event_ids[0]
        bid, _info, finish_res = self._upload_bundle(
            self.viewer, _make_zip_bytes(), filename="rbac.zip", error_group_fingerprint=_fp("rbac-1")
        )
        self.assertTrue(finish_res["ok"])
        bundle = self.env["hp.diagnostics.bundle"].browse(bid)
        self.assertEqual(bundle.error_group_id, group)

        # Viewer and Engineer cannot read/create/write/unlink telemetry models
        for actor in (self.viewer, self.alice):
            for model_name, rec in (
                ("hp.error.group", group),
                ("hp.error.event", event),
                ("hp.diagnostics.bundle", bundle),
            ):
                Model = self._model(model_name, actor)
                self._assert_raises_all(AccessError, (
                    lambda m=Model: m.search([]),
                    lambda r=rec, a=actor: r.with_user(a).read(["id"]),
                    lambda r=rec, a=actor: r.with_user(a).write({}),
                    lambda r=rec, a=actor: r.with_user(a).unlink(),
                ))

        # Admin can read and manage telemetry models
        self.assertTrue(self._model("hp.error.group", self.pdm_admin).search([("id", "=", group.id)]))
        self.assertTrue(self._model("hp.error.event", self.pdm_admin).search([("id", "=", event.id)]))
        self.assertTrue(self._model("hp.diagnostics.bundle", self.pdm_admin).search([("id", "=", bundle.id)]))
        self.assertTrue(bundle.with_user(self.pdm_admin).read(["token"])[0]["token"])

    # ------------------------------------------------------------ chunked ZIP upload

    def test_bundle_upload_chunked_idempotent_mismatch_and_non_zip(self):
        self._set_setting("client_diagnostics_upload_enabled", boolean=False)
        payload = _make_zip_bytes({"a.log": b"hello" * 200})
        sha256 = hashlib.sha256(payload).hexdigest()
        with self.assertRaises(UserError):
            self._model("hp.diagnostics.bundle", self.viewer).bundle_begin(len(payload), sha256, "d.zip")

        self._set_setting("client_diagnostics_upload_enabled", boolean=True)
        self._set_setting("telemetry_max_bundle_mb", integer=1)

        # Bad filename / extension / size / sha256
        Bundle = self._model("hp.diagnostics.bundle", self.viewer)
        self._assert_raises_all(ValidationError, (
            lambda: Bundle.bundle_begin(len(payload), sha256, "../evil.zip"),
            lambda: Bundle.bundle_begin(len(payload), sha256, "notazip.txt"),
        ))
        self._assert_raises_all(UserError, (
            lambda: Bundle.bundle_begin(0, sha256, "zero.zip"),
            lambda: Bundle.bundle_begin(2 * 1024 * 1024, sha256, "big.zip"),
            lambda: Bundle.bundle_begin(len(payload), "bad", "badsha.zip"),
        ))

        # Checksum mismatch resets received to 0, retry succeeds
        wrong = b"X" * len(payload)
        bid, _info, _ = self._upload_bundle(self.alice, wrong, filename="retry.zip", finish=False)
        self.env["hp.diagnostics.bundle"].sudo().browse(bid).write({"sha256": sha256})
        self._next_rpc()
        bad_res = self._model("hp.diagnostics.bundle", self.alice).bundle_finish(bid)
        self._assert_items(bad_res, {"ok": False, "id": bid, "reason": "checksum_mismatch"})
        self.assertEqual(self.env["hp.diagnostics.bundle"].sudo().browse(bid).received, 0)

        # Cross-user tamper denied
        Bob = self._model("hp.diagnostics.bundle", self.bob)
        self._assert_raises_all(AccessError, (
            lambda: Bob.bundle_chunk(bid, 0, b64(b"evil")),
            lambda: Bob.bundle_finish(bid),
        ))

        # Idempotent offset mismatch returns current received
        Alice = self._model("hp.diagnostics.bundle", self.alice)
        mid = len(payload) // 2
        self.assertEqual(Alice.bundle_chunk(bid, 0, b64(payload[:mid])), mid)
        self.assertEqual(Alice.bundle_chunk(bid, 0, b64(payload[:mid])), mid)
        self.assertEqual(Alice.bundle_chunk(bid, mid, b64(payload[mid:])), len(payload))
        ok_res = Alice.bundle_finish(bid)
        self._assert_items(ok_res, {"ok": True, "id": bid, "state": "stored", "size": len(payload), "sha256": sha256})

        rec = self.env["hp.diagnostics.bundle"].sudo().browse(bid)
        spool_path = rec._spool_path()
        self.assertTrue(rec.attachment_id)
        self.assertEqual(rec.attachment_id.mimetype, "application/zip")
        self.assertEqual(rec.attachment_id.res_model, "hp.diagnostics.bundle")
        self.assertEqual(rec.attachment_id.res_field, "attachment_id")
        self.assertEqual(rec.attachment_id.res_id, rec.id)
        self.env.cr.postcommit.run()
        self.assertFalse(os.path.exists(spool_path))

        # Non-ZIP rejected and spool removed
        bad_payload = b"not a zip file at all"
        bad_bid, _info, _ = self._upload_bundle(self.alice, bad_payload, filename="fake.zip", finish=False)
        bad_spool = self.env["hp.diagnostics.bundle"].sudo().browse(bad_bid)._spool_path()
        self.assertTrue(os.path.exists(bad_spool))
        with self.assertRaises(UserError):
            Alice.bundle_finish(bad_bid)
        self.assertFalse(os.path.exists(bad_spool))

    # ------------------------------------------------------------ retention GC

    def test_gc_telemetry_removes_expired_and_stale_records(self):
        self._set_setting("client_telemetry_mode", char="errors")
        self._set_setting("client_diagnostics_upload_enabled", boolean=True)
        self._set_setting("telemetry_retention_days", integer=30)

        Group = self._model("hp.error.group", self.alice)
        old_res = Group.ingest_batch([_event("gc-old")], self.node_a.name)
        new_res = Group.ingest_batch([_event("gc-new")], self.node_a.name)
        old_gid = old_res["group_ids"][0]
        new_gid = new_res["group_ids"][0]

        stale_bid, _, _ = self._upload_bundle(self.alice, _make_zip_bytes(), filename="stale.zip", finish=False)
        fresh_bid, _, _ = self._upload_bundle(self.alice, _make_zip_bytes(), filename="fresh.zip", finish=False)
        old_stored_bid, _, _ = self._upload_bundle(self.alice, _make_zip_bytes(), filename="old.zip", finish=True)

        Bundle = self.env["hp.diagnostics.bundle"].sudo()
        stale_spool = Bundle.browse(stale_bid)._spool_path()
        old_attachment_id = Bundle.browse(old_stored_bid).attachment_id.id

        old_dt = fields.Datetime.now() - timedelta(days=45)
        stale_dt = fields.Datetime.now() - timedelta(days=2)
        self.env.cr.execute("UPDATE hp_error_group SET last_seen_utc = %s WHERE id = %s", [old_dt, old_gid])
        self.env.cr.execute("UPDATE hp_error_event SET last_seen_utc = %s WHERE group_id = %s", [old_dt, old_gid])
        self.env.cr.execute("UPDATE hp_diagnostics_bundle SET create_date = %s WHERE id = %s", [stale_dt, stale_bid])
        self.env.cr.execute("UPDATE hp_diagnostics_bundle SET create_date = %s WHERE id = %s", [old_dt, old_stored_bid])
        self._next_rpc()

        summary = self.env["hp.error.group"].sudo()._gc_telemetry()
        self.assertGreaterEqual(summary["groups_deleted"], 1)
        self.assertGreaterEqual(summary["events_deleted"], 1)
        self.assertEqual(summary["bundles_deleted"], 2)

        self.assertFalse(self.env["hp.error.group"].sudo().browse(old_gid).exists())
        self.assertTrue(self.env["hp.error.group"].sudo().browse(new_gid).exists())
        self.assertFalse(Bundle.browse(stale_bid).exists())
        self.assertFalse(Bundle.browse(old_stored_bid).exists())
        self.assertFalse(self.env["ir.attachment"].sudo().browse(old_attachment_id).exists())
        self.assertTrue(Bundle.browse(fresh_bid).exists())

        self.env.cr.postcommit.run()
        self.assertFalse(os.path.exists(stale_spool))
