"""Grouped client error telemetry and chunked diagnostics bundle uploads."""
import base64
import binascii
import hashlib
import json
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone

from odoo import api, fields, models
from odoo.exceptions import AccessError, UserError, ValidationError
from odoo.tools import config

from . import hp_guard, hp_upload

_logger = logging.getLogger(__name__)

TELEMETRY_MODES = ("off", "crashes_only", "errors")
ALLOWED_LEVELS = ("error", "critical", "crash")
_LEVEL_RANK = {"error": 1, "critical": 2, "crash": 3}

MAX_BATCH_EVENTS = 50
MAX_BATCH_BYTES = 128 * 1024
MAX_EVENTS_PER_GROUP = 50
MAX_EVENT_COUNT = 10000
MAX_EVENTS_PER_USER_HOUR = 200

MAX_CATEGORY_LEN = 128
MAX_VERSION_LEN = 64
MAX_EXCEPTION_TYPE_LEN = 256
MAX_MESSAGE_LEN = 2000
MAX_STACK_TRACE_LEN = 16000
MAX_CORRELATION_ID_LEN = 64
MAX_RID_LEN = 32
MAX_OS_LEN = 256
MAX_RUNTIME_LEN = 128
MAX_CONTEXT_JSON_LEN = 4096
MAX_NOTES_LEN = 2000
MAX_TITLE_LEN = 200

BUNDLE_CHUNK_BYTES = 4 * 1024 * 1024
MAX_BUNDLES_PER_USER_HOUR = 10
DEFAULT_RETENTION_DAYS = 60
MIN_RETENTION_DAYS = 1
MAX_RETENTION_DAYS = 3650
DEFAULT_MAX_BUNDLE_MB = 50
MIN_MAX_BUNDLE_MB = 1
MAX_MAX_BUNDLE_MB = 200
STALE_UPLOAD_LIFETIME = timedelta(days=1)

_SHA256_LOWER = re.compile(r"^[0-9a-f]{64}$")
_ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06")
_SENSITIVE_CONTEXT_KEY = re.compile(
    r"(?i)(password|passwd|pwd|token|api[_-]?key|apikey|secret|authorization|cookie|session[_-]?id)"
)

_REDACTION_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_KEY]"),
    (re.compile(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)[^\s\"',;]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"),
    (
        re.compile(
            r"(?i)([\"']?(?:password|passwd|pwd|access[_-]?token|refresh[_-]?token|id[_-]?token|"
            r"auth[_-]?token|api[_-]?key|apikey|client[_-]?secret|secret|token|session[_-]?id|"
            r"set-cookie|cookie)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&,;}\]]+)"
        ),
        r"\1[REDACTED]",
    ),
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^:/\s@]+:)[^@\s/]+(@)"), r"\1[REDACTED]\2"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), "[REDACTED_JWT]"),
    (re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/=_-]{80,}(?![A-Za-z0-9+/_-])"), "[REDACTED_B64]"),
)


def _spool_dir(dbname):
    return os.path.join(config.filestore(dbname), "hackpdm_diagnostics_spool")


def redact_text(value):
    """Mask passwords, tokens, API keys, auth headers, private keys, JWTs, and long base64 blobs."""
    if not value:
        return ""
    if not isinstance(value, str):
        value = str(value)
    result = value
    for pattern, replacement in _REDACTION_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def _clean_text(value, max_len, *, redact=True):
    """Convert optional string input to redacted, length-capped string or empty string."""
    if value is None or value is False:
        return ""
    if not isinstance(value, str):
        return ""
    cleaned = redact_text(value) if redact else value
    return cleaned[:max_len]


def _parse_utc_datetime(raw, fallback):
    """Parse an ISO-8601 timestamp into a naive UTC datetime, falling back if invalid."""
    if not isinstance(raw, str) or not raw.strip():
        return fallback
    text = raw.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return fallback
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _clean_context(raw_context):
    """Validate optional string->string context dict, redact values, and cap serialized JSON size."""
    if not raw_context:
        return "{}"
    if not isinstance(raw_context, dict):
        return "{}"
    cleaned = {}
    size = 2  # "{}"
    for key, val in raw_context.items():
        if not isinstance(key, str) or not key or not isinstance(val, str):
            continue
        safe_key = key[:128]
        safe_val = "[REDACTED]" if _SENSITIVE_CONTEXT_KEY.search(safe_key) else redact_text(val)[:1024]
        entry_json = json.dumps({safe_key: safe_val}, ensure_ascii=False)
        extra = len(entry_json) - 2 + (1 if cleaned else 0)
        if size + extra > MAX_CONTEXT_JSON_LEN:
            break
        cleaned[safe_key] = safe_val
        size += extra
    return json.dumps(cleaned, ensure_ascii=False, sort_keys=True)


def _require_viewer(env):
    """Raise AccessError unless caller belongs to hackpdm.group_pdm_viewer (or superuser)."""
    if not (env.su or env.user.has_group("hackpdm.group_pdm_viewer")):
        raise AccessError("HackPDM viewer access is required for telemetry endpoints.")


def _get_setting_char(env, name, default=""):
    rec = env["hp.settings"].sudo().search([("name", "=", name)], limit=1)
    if not rec or not rec.char_value:
        return default
    return rec.char_value.strip()


def _get_setting_bool(env, name, default=False):
    return env["hp.settings"].get_bool(name, default=default)


def _get_setting_int(env, name, default, *, min_value, max_value):
    rec = env["hp.settings"].sudo().search([("name", "=", name)], limit=1)
    raw = rec.int_value if rec else default
    if not isinstance(raw, int) or isinstance(raw, bool):
        raw = default
    if raw < min_value:
        return min_value
    if raw > max_value:
        return max_value
    return raw


def _get_telemetry_mode(env):
    mode = _get_setting_char(env, "client_telemetry_mode", "off").lower()
    return mode if mode in TELEMETRY_MODES else "off"


def _resolve_node_id(env, node_name):
    if not isinstance(node_name, str) or not node_name.strip():
        return False
    node = env["hp.node"].sudo().search([("name", "=", node_name.strip())], limit=1)
    return node.id if node else False


def _remove_bundle_spool_if_stored(dbname, bundle_id, path):
    try:
        from odoo import registry
        with registry(dbname).cursor() as cr:
            cr.execute("SELECT state FROM hp_diagnostics_bundle WHERE id = %s", [bundle_id])
            row = cr.fetchone()
            if not row or row[0] != "stored":
                return
    except Exception as exc:  # noqa: BLE001
        _logger.warning("could not verify bundle %s state before removing spool %s: %s", bundle_id, path, exc)
        return
    hp_upload._remove_file(path)


class hp_error_group(models.Model):
    _name = "hp.error.group"
    _description = "Grouped client error telemetry"
    _inherit = ["hp.domain.guard", "hp.admin.only"]
    _order = "last_seen_utc desc, id desc"
    _sql_constraints = [
        (
            "fingerprint_client_version_uniq",
            "unique (fingerprint, client_version)",
            "Error group fingerprint and client version must be unique.",
        ),
    ]

    fingerprint = fields.Char(required=True, index=True, readonly=True)
    client_version = fields.Char(required=True, index=True, readonly=True)
    level = fields.Selection(
        [("error", "Error"), ("critical", "Critical"), ("crash", "Crash")],
        required=True, index=True, default="error",
    )
    category = fields.Char(required=True, index=True)
    exception_type = fields.Char(index=True)
    title = fields.Char(string="Summary", required=True)
    sample_message = fields.Text()
    sample_stack_trace = fields.Text()
    state = fields.Selection(
        [("open", "Open"), ("resolved", "Resolved"), ("ignored", "Ignored")],
        required=True, index=True, default="open",
    )
    occurrence_count = fields.Integer(required=True, default=0)
    affected_node_count = fields.Integer(required=True, default=0)
    affected_user_count = fields.Integer(required=True, default=0)
    first_seen_utc = fields.Datetime(required=True, index=True)
    last_seen_utc = fields.Datetime(required=True, index=True)
    last_rid = fields.Char(string="Last RID")
    last_os_description = fields.Char(string="Last OS")
    last_runtime_description = fields.Char(string="Last Runtime")
    resolved_at = fields.Datetime(readonly=True)
    resolved_by = fields.Many2one(comodel_name="res.users", ondelete="set null", readonly=True)
    event_ids = fields.One2many(comodel_name="hp.error.event", inverse_name="group_id", string="Events")
    bundle_ids = fields.One2many(
        comodel_name="hp.diagnostics.bundle", inverse_name="error_group_id", string="Diagnostics Bundles"
    )
    event_count = fields.Integer(compute="_compute_counts")
    bundle_count = fields.Integer(compute="_compute_counts")

    def _compute_counts(self):
        for rec in self:
            rec.event_count = len(rec.event_ids)
            rec.bundle_count = len(rec.bundle_ids)

    def action_mark_resolved(self):
        hp_guard.require_admin(self.env, "resolve hp.error.group")
        self.write({
            "state": "resolved",
            "resolved_at": fields.Datetime.now(),
            "resolved_by": self.env.uid,
        })
        return True

    def action_mark_ignored(self):
        hp_guard.require_admin(self.env, "ignore hp.error.group")
        self.write({"state": "ignored"})
        return True

    def action_reopen(self):
        hp_guard.require_admin(self.env, "reopen hp.error.group")
        self.write({"state": "open", "resolved_at": False, "resolved_by": False})
        return True

    @api.model
    def ingest_batch(self, events, node_name=False):
        """Ingest a batch of redacted, grouped client error events under server policy and rate limits."""
        _require_viewer(self.env)
        mode = _get_telemetry_mode(self.env)
        if mode == "off":
            dropped = len(events) if isinstance(events, (list, tuple)) else 0
            return {
                "accepted": 0,
                "dropped": dropped,
                "disabled": True,
                "rate_limited": False,
                "mode": mode,
                "group_ids": [],
            }

        if not isinstance(events, (list, tuple)) or not events:
            raise UserError("ingest_batch expects a non-empty list of event dictionaries.")
        if len(events) > MAX_BATCH_EVENTS:
            raise UserError(f"ingest_batch accepts at most {MAX_BATCH_EVENTS} events per batch.")
        try:
            serialized = json.dumps(events, ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise UserError(f"ingest_batch payload is not JSON-serializable: {exc}") from exc
        if len(serialized.encode("utf-8")) > MAX_BATCH_BYTES:
            raise UserError(f"ingest_batch payload exceeds {MAX_BATCH_BYTES} bytes.")

        one_hour_ago = fields.Datetime.now() - timedelta(hours=1)
        self.env.cr.execute(
            "SELECT COUNT(*) FROM hp_error_event WHERE user_id = %s AND create_date >= %s",
            [self.env.uid, one_hour_ago],
        )
        recent_count = self.env.cr.fetchone()[0]
        remaining_quota = MAX_EVENTS_PER_USER_HOUR - recent_count
        if remaining_quota <= 0:
            return {
                "accepted": 0,
                "dropped": len(events),
                "disabled": False,
                "rate_limited": True,
                "mode": mode,
                "group_ids": [],
            }

        now = fields.Datetime.now()
        node_id = _resolve_node_id(self.env, node_name)
        accepted = 0
        dropped = 0
        rate_limited = False
        touched_group_ids = set()
        ordered_group_ids = []

        for raw_event in events:
            if accepted >= remaining_quota:
                rate_limited = True
                dropped += 1
                continue
            parsed = self._validate_and_normalize_event(raw_event, mode, now)
            if parsed is None:
                dropped += 1
                continue
            group_id = self._upsert_group_and_record_event(parsed, node_id)
            accepted += 1
            if group_id not in touched_group_ids:
                touched_group_ids.add(group_id)
                ordered_group_ids.append(group_id)

        if touched_group_ids:
            self._prune_and_refresh_groups(touched_group_ids)

        return {
            "accepted": accepted,
            "dropped": dropped,
            "disabled": False,
            "rate_limited": rate_limited,
            "mode": mode,
            "group_ids": ordered_group_ids,
        }

    def _validate_and_normalize_event(self, raw_event, mode, now):
        if not isinstance(raw_event, dict):
            return None
        fingerprint = raw_event.get("fingerprint")
        if not isinstance(fingerprint, str) or not _SHA256_LOWER.match(fingerprint):
            return None
        level = raw_event.get("level")
        if not isinstance(level, str) or level not in ALLOWED_LEVELS:
            return None
        if mode == "crashes_only" and level != "crash":
            return None
        category = raw_event.get("category")
        if not isinstance(category, str) or not category.strip():
            return None
        category = category.strip()[:MAX_CATEGORY_LEN]
        client_version = raw_event.get("client_version")
        if not isinstance(client_version, str) or not client_version.strip():
            return None
        client_version = client_version.strip()[:MAX_VERSION_LEN]

        raw_count = raw_event.get("count", 1)
        if isinstance(raw_count, bool) or not isinstance(raw_count, int):
            return None
        count = max(1, min(raw_count, MAX_EVENT_COUNT))

        exception_type = _clean_text(raw_event.get("exception_type"), MAX_EXCEPTION_TYPE_LEN)
        message = _clean_text(raw_event.get("message"), MAX_MESSAGE_LEN)
        stack_trace = _clean_text(raw_event.get("stack_trace"), MAX_STACK_TRACE_LEN)
        correlation_id = _clean_text(raw_event.get("correlation_id"), MAX_CORRELATION_ID_LEN, redact=False)
        rid = _clean_text(raw_event.get("rid"), MAX_RID_LEN, redact=False)
        os_description = _clean_text(raw_event.get("os_description"), MAX_OS_LEN)
        runtime_description = _clean_text(raw_event.get("runtime_description"), MAX_RUNTIME_LEN)
        context_json = _clean_context(raw_event.get("context"))

        first_seen = _parse_utc_datetime(raw_event.get("first_seen_utc"), now)
        last_seen = _parse_utc_datetime(raw_event.get("last_seen_utc"), first_seen)
        if first_seen > last_seen:
            first_seen, last_seen = last_seen, first_seen

        if exception_type and message:
            title = f"{exception_type}: {message}"
        else:
            title = exception_type or message or category
        title = title.splitlines()[0][:MAX_TITLE_LEN] if title else category

        return {
            "fingerprint": fingerprint,
            "client_version": client_version,
            "level": level,
            "category": category,
            "exception_type": exception_type,
            "title": title,
            "message": message,
            "stack_trace": stack_trace,
            "count": count,
            "first_seen_utc": first_seen,
            "last_seen_utc": last_seen,
            "correlation_id": correlation_id,
            "rid": rid,
            "os_description": os_description,
            "runtime_description": runtime_description,
            "context_json": context_json,
        }

    def _upsert_group_and_record_event(self, ev, node_id):
        uid = self.env.uid
        self.env.cr.execute(
            """
            INSERT INTO hp_error_group (
                fingerprint, client_version, level, category, exception_type,
                title, sample_message, sample_stack_trace, state,
                occurrence_count, affected_node_count, affected_user_count,
                first_seen_utc, last_seen_utc, last_rid, last_os_description, last_runtime_description,
                create_uid, write_uid, create_date, write_date
            ) VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, 'open',
                %s, 0, 0,
                %s, %s, %s, %s, %s,
                %s, %s, NOW() AT TIME ZONE 'UTC', NOW() AT TIME ZONE 'UTC'
            )
            ON CONFLICT (fingerprint, client_version) DO UPDATE SET
                level = CASE
                    WHEN hp_error_group.level = 'crash' OR EXCLUDED.level = 'crash' THEN 'crash'
                    WHEN hp_error_group.level = 'critical' OR EXCLUDED.level = 'critical' THEN 'critical'
                    ELSE 'error'
                END,
                occurrence_count = hp_error_group.occurrence_count + EXCLUDED.occurrence_count,
                first_seen_utc = LEAST(hp_error_group.first_seen_utc, EXCLUDED.first_seen_utc),
                last_seen_utc = GREATEST(hp_error_group.last_seen_utc, EXCLUDED.last_seen_utc),
                sample_message = COALESCE(NULLIF(EXCLUDED.sample_message, ''), hp_error_group.sample_message),
                sample_stack_trace = COALESCE(NULLIF(EXCLUDED.sample_stack_trace, ''), hp_error_group.sample_stack_trace),
                exception_type = COALESCE(NULLIF(EXCLUDED.exception_type, ''), hp_error_group.exception_type),
                last_rid = COALESCE(NULLIF(EXCLUDED.last_rid, ''), hp_error_group.last_rid),
                last_os_description = COALESCE(NULLIF(EXCLUDED.last_os_description, ''), hp_error_group.last_os_description),
                last_runtime_description = COALESCE(NULLIF(EXCLUDED.last_runtime_description, ''), hp_error_group.last_runtime_description),
                state = CASE WHEN hp_error_group.state = 'resolved' THEN 'open' ELSE hp_error_group.state END,
                resolved_at = CASE WHEN hp_error_group.state = 'resolved' THEN NULL ELSE hp_error_group.resolved_at END,
                resolved_by = CASE WHEN hp_error_group.state = 'resolved' THEN NULL ELSE hp_error_group.resolved_by END,
                write_uid = EXCLUDED.write_uid,
                write_date = NOW() AT TIME ZONE 'UTC'
            RETURNING id
            """,
            [
                ev["fingerprint"], ev["client_version"], ev["level"], ev["category"],
                ev["exception_type"] or None, ev["title"], ev["message"] or None,
                ev["stack_trace"] or None, ev["count"], ev["first_seen_utc"], ev["last_seen_utc"],
                ev["rid"] or None, ev["os_description"] or None, ev["runtime_description"] or None,
                uid, uid,
            ],
        )
        group_id = self.env.cr.fetchone()[0]
        self.env["hp.error.event"].sudo().create({
            "group_id": group_id,
            "user_id": uid,
            "node_id": node_id,
            "level": ev["level"],
            "category": ev["category"],
            "exception_type": ev["exception_type"] or False,
            "message": ev["message"] or False,
            "stack_trace": ev["stack_trace"] or False,
            "count": ev["count"],
            "first_seen_utc": ev["first_seen_utc"],
            "last_seen_utc": ev["last_seen_utc"],
            "correlation_id": ev["correlation_id"] or False,
            "rid": ev["rid"] or False,
            "os_description": ev["os_description"] or False,
            "runtime_description": ev["runtime_description"] or False,
            "context_json": ev["context_json"],
        })
        return group_id

    def _prune_and_refresh_groups(self, group_ids):
        Event = self.env["hp.error.event"].sudo()
        Event.flush_model(["group_id", "last_seen_utc", "node_id", "user_id"])
        for group_id in sorted(group_ids):
            self.env.cr.execute(
                """
                DELETE FROM hp_error_event
                WHERE id IN (
                    SELECT id FROM hp_error_event
                    WHERE group_id = %s
                    ORDER BY last_seen_utc DESC, id DESC
                    OFFSET %s
                )
                """,
                [group_id, MAX_EVENTS_PER_GROUP],
            )
            self.env.cr.execute(
                """
                UPDATE hp_error_group SET
                    affected_node_count = (
                        SELECT COUNT(DISTINCT node_id) FROM hp_error_event
                        WHERE group_id = %s AND node_id IS NOT NULL
                    ),
                    affected_user_count = (
                        SELECT COUNT(DISTINCT user_id) FROM hp_error_event
                        WHERE group_id = %s AND user_id IS NOT NULL
                    )
                WHERE id = %s
                """,
                [group_id, group_id, group_id],
            )
        self.env["hp.error.event"].invalidate_model()
        self.env["hp.error.group"].invalidate_model()

    @api.model
    def _gc_telemetry(self):
        """Delete expired telemetry groups, events, stale uploading bundles, and spool files."""
        retention_days = _get_setting_int(
            self.env,
            "telemetry_retention_days",
            DEFAULT_RETENTION_DAYS,
            min_value=MIN_RETENTION_DAYS,
            max_value=MAX_RETENTION_DAYS,
        )
        now = fields.Datetime.now()
        cutoff = now - timedelta(days=retention_days)
        stale_upload_cutoff = now - STALE_UPLOAD_LIFETIME

        Event = self.env["hp.error.event"].sudo()
        Group = self.env["hp.error.group"].sudo()
        Bundle = self.env["hp.diagnostics.bundle"].sudo()

        Event.flush_model(["group_id", "last_seen_utc", "create_date"])
        Group.flush_model(["last_seen_utc"])
        Bundle.flush_model(["state", "create_date", "token", "attachment_id"])

        self.env.cr.execute(
            "SELECT DISTINCT group_id FROM hp_error_event WHERE last_seen_utc < %s",
            [cutoff],
        )
        touched_group_ids = {row[0] for row in self.env.cr.fetchall() if row[0]}

        self.env.cr.execute("DELETE FROM hp_error_event WHERE last_seen_utc < %s", [cutoff])
        events_deleted = self.env.cr.rowcount

        self.env.cr.execute("DELETE FROM hp_error_group WHERE last_seen_utc < %s", [cutoff])
        groups_deleted = self.env.cr.rowcount

        surviving_groups = []
        if touched_group_ids:
            self.env.cr.execute(
                "SELECT id FROM hp_error_group WHERE id = ANY(%s)",
                [sorted(touched_group_ids)],
            )
            surviving_groups = [row[0] for row in self.env.cr.fetchall()]
        for group_id in surviving_groups:
            self.env.cr.execute(
                """
                UPDATE hp_error_group SET
                    affected_node_count = (
                        SELECT COUNT(DISTINCT node_id) FROM hp_error_event
                        WHERE group_id = %s AND node_id IS NOT NULL
                    ),
                    affected_user_count = (
                        SELECT COUNT(DISTINCT user_id) FROM hp_error_event
                        WHERE group_id = %s AND user_id IS NOT NULL
                    )
                WHERE id = %s
                """,
                [group_id, group_id, group_id],
            )

        self.env.cr.execute(
            """
            SELECT id FROM hp_diagnostics_bundle
            WHERE (state = 'uploading' AND create_date < %s)
               OR create_date < %s
            ORDER BY id
            FOR UPDATE SKIP LOCKED
            """,
            [stale_upload_cutoff, cutoff],
        )
        bundle_ids = [row[0] for row in self.env.cr.fetchall()]
        bundles_deleted = 0
        if bundle_ids:
            stale_bundles = Bundle.browse(bundle_ids)
            stale_bundles.invalidate_recordset(["state", "create_date", "token", "attachment_id"])
            stale_bundles = stale_bundles.filtered(
                lambda b: (b.state == "uploading" and b.create_date and b.create_date < stale_upload_cutoff)
                or (b.create_date and b.create_date < cutoff)
            )
            if stale_bundles:
                spool_paths = [b._spool_path() for b in stale_bundles if b.token]
                attachments = stale_bundles.mapped("attachment_id")
                bundles_deleted = len(stale_bundles)
                stale_bundles.unlink()
                if attachments:
                    attachments.sudo().unlink()
                for path in spool_paths:
                    self.env.cr.postcommit.add(lambda p=path: hp_upload._remove_file(p))

        Event.invalidate_model()
        Group.invalidate_model()
        Bundle.invalidate_model()

        return {
            "groups_deleted": groups_deleted,
            "events_deleted": events_deleted,
            "bundles_deleted": bundles_deleted,
        }


class hp_error_event(models.Model):
    _name = "hp.error.event"
    _description = "Client error telemetry event"
    _inherit = ["hp.domain.guard", "hp.admin.only"]
    _order = "last_seen_utc desc, id desc"

    group_id = fields.Many2one(
        comodel_name="hp.error.group", required=True, ondelete="cascade", index=True, readonly=True
    )
    user_id = fields.Many2one(comodel_name="res.users", ondelete="set null", index=True, readonly=True)
    node_id = fields.Many2one(comodel_name="hp.node", ondelete="set null", index=True, readonly=True)
    level = fields.Selection(
        [("error", "Error"), ("critical", "Critical"), ("crash", "Crash")],
        required=True, index=True, readonly=True,
    )
    category = fields.Char(required=True, index=True, readonly=True)
    exception_type = fields.Char(readonly=True)
    message = fields.Text(readonly=True)
    stack_trace = fields.Text(readonly=True)
    count = fields.Integer(required=True, default=1, readonly=True)
    first_seen_utc = fields.Datetime(required=True, readonly=True)
    last_seen_utc = fields.Datetime(required=True, index=True, readonly=True)
    correlation_id = fields.Char(index=True, readonly=True)
    rid = fields.Char(string="RID", readonly=True)
    os_description = fields.Char(string="OS", readonly=True)
    runtime_description = fields.Char(string="Runtime", readonly=True)
    context_json = fields.Text(string="Context (JSON)", readonly=True)


class hp_diagnostics_bundle(models.Model):
    _name = "hp.diagnostics.bundle"
    _description = "Client diagnostics bundle upload"
    _inherit = ["hp.domain.guard", "hp.admin.only"]
    _order = "create_date desc, id desc"

    filename = fields.Char(required=True, readonly=True)
    size = fields.Integer(required=True, readonly=True)
    received = fields.Integer(default=0, readonly=True)
    sha256 = fields.Char(string="Expected SHA-256", required=True, readonly=True)
    state = fields.Selection(
        [("uploading", "Uploading"), ("stored", "Stored")],
        default="uploading", required=True, index=True, readonly=True,
    )
    token = fields.Char(readonly=True, copy=False, groups="hackpdm.group_pdm_admin")
    user_id = fields.Many2one(comodel_name="res.users", ondelete="set null", index=True, readonly=True)
    node_id = fields.Many2one(comodel_name="hp.node", ondelete="set null", index=True, readonly=True)
    client_version = fields.Char(readonly=True)
    rid = fields.Char(string="RID", readonly=True)
    os_description = fields.Char(string="OS", readonly=True)
    notes = fields.Text(readonly=True)
    error_group_fingerprint = fields.Char(index=True, readonly=True)
    error_group_id = fields.Many2one(
        comodel_name="hp.error.group", ondelete="set null", index=True, readonly=True
    )
    attachment_id = fields.Many2one(comodel_name="ir.attachment", ondelete="set null", readonly=True)

    @api.model
    def bundle_begin(
        self,
        size,
        sha256,
        filename,
        node_name=False,
        client_version=False,
        rid=False,
        os_description=False,
        notes=False,
        error_group_fingerprint=False,
    ):
        """Start a chunked ZIP diagnostics bundle upload and return its id and chunk size."""
        _require_viewer(self.env)
        if not _get_setting_bool(self.env, "client_diagnostics_upload_enabled", default=False):
            raise UserError("Diagnostics bundle uploads are disabled on this server.")

        one_hour_ago = fields.Datetime.now() - timedelta(hours=1)
        self.env.cr.execute(
            "SELECT COUNT(*) FROM hp_diagnostics_bundle WHERE user_id = %s AND create_date >= %s",
            [self.env.uid, one_hour_ago],
        )
        if self.env.cr.fetchone()[0] >= MAX_BUNDLES_PER_USER_HOUR:
            raise UserError("Diagnostics bundle upload rate limit exceeded. Try again later.")

        max_bundle_mb = _get_setting_int(
            self.env,
            "telemetry_max_bundle_mb",
            DEFAULT_MAX_BUNDLE_MB,
            min_value=MIN_MAX_BUNDLE_MB,
            max_value=MAX_MAX_BUNDLE_MB,
        )
        max_bytes = max_bundle_mb * 1024 * 1024
        hp_guard.require_int(size, f"bundle_begin: invalid size {size!r}", min_value=1)
        if size > max_bytes:
            raise UserError(f"Diagnostics bundles larger than {max_bundle_mb} MiB are not allowed.")

        if not isinstance(sha256, str) or not _SHA256_LOWER.match(sha256.lower()):
            raise UserError("bundle_begin: sha256 must be a 64-character hex string.")
        normalized_sha256 = sha256.lower()

        hp_guard.require_str(filename, "bundle")
        hp_guard.check_name(filename, "bundle")
        if not filename.lower().endswith(".zip"):
            raise ValidationError("Invalid bundle name: diagnostics bundles must have a .zip extension.")

        clean_fingerprint = False
        error_group_id = False
        if error_group_fingerprint:
            if not isinstance(error_group_fingerprint, str) or not _SHA256_LOWER.match(error_group_fingerprint):
                raise UserError("bundle_begin: error_group_fingerprint must be a 64-character lowercase hex string.")
            clean_fingerprint = error_group_fingerprint
            group_domain = [("fingerprint", "=", clean_fingerprint)]
            if isinstance(client_version, str) and client_version.strip():
                group_domain.append(("client_version", "=", client_version.strip()[:MAX_VERSION_LEN]))
            group = self.env["hp.error.group"].sudo().search(group_domain, order="last_seen_utc desc", limit=1)
            if not group:
                group = self.env["hp.error.group"].sudo().search(
                    [("fingerprint", "=", clean_fingerprint)], order="last_seen_utc desc", limit=1
                )
            error_group_id = group.id if group else False

        bundle = self.sudo().create({
            "filename": filename,
            "size": size,
            "received": 0,
            "sha256": normalized_sha256,
            "state": "uploading",
            "token": secrets.token_hex(16),
            "user_id": self.env.uid,
            "node_id": _resolve_node_id(self.env, node_name),
            "client_version": _clean_text(client_version, MAX_VERSION_LEN, redact=False) or False,
            "rid": _clean_text(rid, MAX_RID_LEN, redact=False) or False,
            "os_description": _clean_text(os_description, MAX_OS_LEN) or False,
            "notes": _clean_text(notes, MAX_NOTES_LEN) or False,
            "error_group_fingerprint": clean_fingerprint,
            "error_group_id": error_group_id,
        })
        open(bundle._spool_path(create_dir=True), "wb").close()
        return {"id": bundle.id, "chunk_size": BUNDLE_CHUNK_BYTES}

    @api.model
    def bundle_chunk(self, bundle_id, offset, data):
        """Append one sequential base64 chunk to a diagnostics bundle spool; returns received bytes."""
        _require_viewer(self.env)
        bundle = self._own_uploading_bundle(bundle_id)
        hp_guard.require_int(offset, f"bundle_chunk: invalid offset {offset!r}", min_value=0)
        if not isinstance(data, str):
            raise UserError("bundle_chunk: data is not base64.")
        if offset != bundle.received:
            return bundle.received
        try:
            raw = base64.b64decode(data, validate=True)
        except (binascii.Error, ValueError, TypeError):
            raise UserError("bundle_chunk: data is not base64.")
        if len(raw) > BUNDLE_CHUNK_BYTES:
            raise UserError(f"bundle_chunk: a chunk may hold at most {BUNDLE_CHUNK_BYTES} bytes.")
        if offset + len(raw) > bundle.size:
            raise UserError("bundle_chunk: more data than the declared bundle size.")
        spool_path = bundle._spool_path()
        if not os.path.isfile(spool_path):
            raise UserError(f"Bundle {bundle.id} spool file is missing.")
        with open(spool_path, "r+b") as spool:
            spool.truncate(offset)
            spool.seek(offset)
            spool.write(raw)
        received = offset + len(raw)
        bundle.sudo().write({"received": received})
        return received

    @api.model
    def bundle_finish(self, bundle_id):
        """Verify SHA-256 and ZIP header, attach bundle to filestore, and schedule spool cleanup."""
        _require_viewer(self.env)
        bundle = self._own_uploading_bundle(bundle_id)
        if bundle.received != bundle.size:
            raise UserError(f"bundle_finish: received {bundle.received} of {bundle.size} bytes.")
        spool_path = bundle._spool_path()
        if not os.path.isfile(spool_path):
            raise UserError(f"Bundle {bundle.id} spool file is missing.")

        actual_sha256, actual_sha1, header = bundle._inspect_spool(spool_path)
        if actual_sha256 != bundle.sha256:
            _logger.warning("diagnostics bundle %s checksum mismatch; reset for resend", bundle.id)
            with open(spool_path, "wb"):
                pass
            bundle.sudo().write({"received": 0})
            return {"ok": False, "id": bundle.id, "reason": "checksum_mismatch"}

        if header[:4] not in _ZIP_MAGICS:
            hp_upload._remove_file(spool_path)
            raise UserError("bundle_finish: uploaded file is not a valid ZIP archive.")

        attachment = bundle._attach_spool(spool_path, actual_sha1)
        bundle.sudo().write({"state": "stored", "attachment_id": attachment.id})
        self.env.cr.postcommit.add(
            lambda bid=bundle.id, db=self.env.cr.dbname, p=spool_path: _remove_bundle_spool_if_stored(db, bid, p)
        )
        return {
            "ok": True,
            "id": bundle.id,
            "state": "stored",
            "size": bundle.size,
            "sha256": bundle.sha256,
        }

    def _own_uploading_bundle(self, bundle_id):
        bundle = hp_guard.require_record(
            self.env,
            "hp.diagnostics.bundle",
            bundle_id,
            not_found_msg=f"Diagnostics bundle {bundle_id!r} does not exist.",
            sudo=True,
        )
        self.env.cr.execute("SELECT id FROM hp_diagnostics_bundle WHERE id = %s FOR UPDATE", [bundle.id])
        bundle.invalidate_recordset(["user_id", "state", "received", "size", "sha256", "filename", "token"])
        if bundle.user_id.id != self.env.uid and not self.env.su:
            raise AccessError("You can only modify your own diagnostics bundles.")
        if bundle.state != "uploading":
            raise UserError(f"Diagnostics bundle {bundle.id} is already finished.")
        return bundle

    def _spool_path(self, create_dir=False):
        self.ensure_one()
        directory = _spool_dir(self.env.cr.dbname)
        if create_dir:
            os.makedirs(directory, exist_ok=True)
        return os.path.join(directory, f"{self.id}-{self.sudo().token}")

    def _inspect_spool(self, spool_path):
        sha256 = hashlib.sha256()
        sha1 = hashlib.sha1()
        header = b""
        with open(spool_path, "rb") as spool:
            for block in iter(lambda: spool.read(1024 * 1024), b""):
                if len(header) < 4:
                    header += block[: 4 - len(header)]
                sha256.update(block)
                sha1.update(block)
        return sha256.hexdigest(), sha1.hexdigest(), header

    def _attach_spool(self, spool_path, sha1_hex):
        self.ensure_one()
        Attachment = self.env["ir.attachment"].sudo()
        values = {
            "name": f"{self.id}.{self.filename}",
            "type": "binary",
            "res_model": self._name,
            "res_field": "attachment_id",
            "res_id": self.id,
            "mimetype": "application/zip",
        }
        if Attachment._storage() == "file":
            fname = f"{sha1_hex[:2]}/{sha1_hex}"
            target = Attachment._full_path(fname)
            if not os.path.isfile(target):
                os.makedirs(os.path.dirname(target), exist_ok=True)
                Attachment._mark_for_gc(fname)
                hp_upload._link_or_copy(spool_path, target)
            attachment = Attachment.create(values)
            self.env.cr.execute(
                "UPDATE ir_attachment SET store_fname = %s, checksum = %s, file_size = %s, "
                "index_content = NULL, db_datas = NULL WHERE id = %s",
                [fname, sha1_hex, self.size, attachment.id],
            )
            attachment.invalidate_recordset()
            return attachment
        with open(spool_path, "rb") as spool:
            return Attachment.create(dict(values, raw=spool.read()))
