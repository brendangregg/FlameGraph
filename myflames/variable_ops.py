"""Server variable operations and how a sensitive value is described in the audit."""
import json
import time

from . import dbops

#: The audit trail's operation name per mode (dbops.PRIVILEGE_OPERATIONS style).
OPERATIONS = {"global": "set_global", "persist": "set_persist", "persist_only": "set_persist_only",
              "session": "set_session", "reset_persist": "reset_persist"}
MAX_VALUE_LENGTH = 4096

#: Fixed, value-free refusal texts per problem code for sensitive variables.
#: Never quote the requested value or state its own length (limits only).
_SENSITIVE_PROBLEM_TEXT = {
    "invalid_value": "The requested value is not valid for this variable's type or format.",
    "out_of_range": "The requested value is outside the allowed range for this variable.",
    "value_too_long": "The value must be at most %d characters." % MAX_VALUE_LENGTH,
    "line_break": "The value cannot contain line breaks.",
    "redacted_value": "Enter a new sensitive value; the hidden-value marker cannot be used as a replacement.",
    "mode_unavailable": "This change mode is not available for this variable on this server.",
    "identity_unavailable": "Could not verify the server identity. Nothing can be changed until the target server can be identified.",
    "validation_unavailable": "myflames cannot fully validate a value for SET PERSIST_ONLY on this variable.",
    "persisted_unreadable": "The persisted state must be readable before changing it.",
}
_SENSITIVE_PROBLEM_FALLBACK = "The requested change was refused for this sensitive variable."


def _sensitive_problem(problem):
    """Keep the problem code with a fixed, value-free message."""
    code = problem.get("code") if isinstance(problem, dict) else None
    safe_code = code if isinstance(code, str) and code in _SENSITIVE_PROBLEM_TEXT else "refused"
    return {"code": safe_code, "message": _SENSITIVE_PROBLEM_TEXT.get(safe_code, _SENSITIVE_PROBLEM_FALLBACK)}


class _SensitiveAudit(object):
    """Redact secret-variable values at persistence and in public result copies.

    Connection passwords are covered by AuditTrail. A variable can contain
    an unrelated credential, including a numeric password, so redact by its
    explicit variable policy instead of trying to recognize secret text.
    """
    _VALUES = frozenset(('statement', 'requested', 'value', 'default', 'global_value', 'session_value',
                         'persisted_value', 'global', 'session', 'persisted', 'display', 'literal',
                         'config_line', 'sent', 'statements', 'undo', 'message', 'error', 'text',
                         'description', 'notes', 'caveats', 'reasons', 'reason', 'note', 'values'))

    def __init__(self, audit):
        self.audit = audit
        self._problem_messages = []
        self._pending_scrub = None

    def __getattr__(self, name):
        return getattr(self.audit, name)

    def __setattr__(self, name, value):
        if name in ('audit', '_problem_messages', '_pending_scrub'):
            object.__setattr__(self, name, value)
        else:
            setattr(self.audit, name, value)

    @classmethod
    def _safe(cls, value, field=None):
        if field == "problems" and isinstance(value, list):
            return [_sensitive_problem(item) if isinstance(item, dict) else cls._safe(item, field)
                    for item in value]
        if isinstance(value, dict):
            return {key: cls._safe(item, key) for key, item in value.items()}
        if isinstance(value, list):
            return [cls._safe(item, field) for item in value]
        return dbops.REDACTED if value is not None and field in cls._VALUES else value

    def _remember_problems(self, target):
        """Retain only fixed texts, never a target's free-form diagnostics."""
        if not isinstance(target, dict):
            return
        problems = target.get('problems')
        if isinstance(problems, list):
            for problem in problems:
                message = _sensitive_problem(problem)['message']
                if message not in self._problem_messages:
                    self._problem_messages.append(message)
        if isinstance(target.get('plan'), dict):
            self._remember_problems(target['plan'])

    def _message(self):
        return ' '.join(['Sensitive variable change: values are redacted.'] + self._problem_messages)

    def attempt(self, statements, target=None, verified=None):
        self._remember_problems(target)
        return self.audit.attempt([dbops.REDACTED for _ in statements],
                                  target=self._safe(target), verified=self._safe(verified))

    def scrub_pending(self, statements, target=None, verified=None):
        """Scrub an already-inserted pending audit row when sensitivity is first seen after sending."""
        inner = self.audit
        if not getattr(inner, "pending", False):
            return False
        store = getattr(inner, "store", None)
        if store is None or not hasattr(store, "audit_complete"):
            return False
        self._remember_problems(target)
        redacted_statements = [dbops.REDACTED for _ in (statements or ())]
        if hasattr(inner, "_attempt_statements"):
            inner._attempt_statements = tuple(redacted_statements)
        password = getattr(inner, "password", None)
        fields = {
            "statements": json.dumps(redacted_statements, ensure_ascii=False),
            "target": dbops._json(self._safe(target), password),
            "verified": dbops._json(self._safe(verified), password),
        }
        try:
            ok = bool(store.audit_complete(inner.id, fields))
        except Exception:
            ok = False
        self._pending_scrub = None if ok else fields
        return ok

    def complete(self, status, outcome=None, error=None, message=None, **kwargs):
        if 'after' in kwargs:
            self._remember_problems(kwargs['after'])
            kwargs['after'] = self._safe(kwargs['after'])
        code = dbops.error_code(str(error)) if error is not None else None
        pending_scrub = self._pending_scrub
        inner = self.audit
        if pending_scrub is not None:
            if getattr(inner, "id", None) is None or getattr(inner, "finished", False):
                return None
            store = getattr(inner, "store", None)
            if store is not None and hasattr(store, "audit_complete"):
                inner.finished = True
                started = getattr(inner, "started", None)
                duration = (time.monotonic() - started) * 1000.0 if started is not None else None
                password = getattr(inner, "password", None)
                fields = dbops._finish_fields(
                    status,
                    outcome=outcome,
                    error=code,
                    message=self._message(),
                    rows_affected=kwargs.get("rows_affected"),
                    after=kwargs.get("after"),
                    duration_ms=duration,
                    password=password,
                )
                fields.update(pending_scrub)
                try:
                    store.audit_complete(inner.id, fields)
                    self._pending_scrub = None
                except Exception:
                    pass
                return None
        return self.audit.complete(status, outcome=outcome, error=code,
                                   message=self._message(), **kwargs)

    def complete_unsent(self, status, statements, outcome=None, message=None, error=None):
        code = dbops.error_code(str(error)) if error is not None else None
        return self.audit.complete_unsent(status, [dbops.REDACTED for _ in statements], outcome=outcome,
            message=self._message(), error=code)

    def outcome(self, statements, status, outcome=None, message=None, error=None, target=None, verified=None):
        self._remember_problems(target)
        code = dbops.error_code(str(error)) if error is not None else None
        return self.audit.outcome([dbops.REDACTED for _ in statements], status, outcome=outcome,
            message=self._message(), error=code,
            target=self._safe(target), verified=self._safe(verified))

    def fail(self, exc, statements=()):
        # Reuse the outcome classification while keeping every persistence
        # call on this wrapper, including exceptions before apply_change.
        return dbops.AuditTrail.fail(self, exc, statements)
