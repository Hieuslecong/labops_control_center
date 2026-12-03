"""
Evidence normalization, secret scrubbing, and bounded payload serialization for LabOps V5.1 MCP.
- Always strips credentials/tokens/private-keys/URL-secrets/tracebacks BEFORE model, MCP, memory, or audit persistence.
- Never fabricates missing/null telemetry as 0 (`SEED-013`).
- Preserves STALE vs FRESH distinction with explicit `observed_at` (`SEED-008`, `SEED-010`).
"""
from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

from app.services.assistant_v4.admin_action_catalog import SENSITIVE_FIELD_KEYS, redact_sensitive_payload
from app.services.assistant_v4.event_store import redact_text
from app.services.assistant_v5.contracts import ToolEvidenceV51

MAX_MCP_TOOL_RESULT_BYTES = 16384

_EXTRA_SECRET_RE: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"([?&](?:token|key|api_key|secret|password|auth|code|sig)=)([^&\s]+)", re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(https?://)([^:@/\s]+):([^@/\s]+)@", re.IGNORECASE), r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"\b(labops[_-]?(?:secret|canary|token|key)[_-]?[A-Za-z0-9_-]{6,})\b", re.IGNORECASE), "[REDACTED_SECRET]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|glpat|xoxb|xoxp|AKIA)[A-Za-z0-9_-]{10,}\b"), "[REDACTED_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\b[A-Za-z0-9+/]{48,}={0,2}\b"), "[REDACTED_B64]"),
    (re.compile(r'(?i)("?(?:password|secret|private_key|api_key|auth_token|cookie|session_secret)"?\s*[:=]\s*["\']?)([^\s"\',;}{]+)'), r"\1[REDACTED]"),
]

_SENSITIVE_KEYS_V51 = SENSITIVE_FIELD_KEYS | frozenset(
    {
        "api_key",
        "router_api_key",
        "zalo_bot_token",
        "bot_token",
        "session_secret",
        "admin_api_token",
        "node_agent_token",
        "delegation_secret",
        "wg_private_key",
        "ssh_private_key",
        "cookie",
        "set_cookie",
        "authorization",
        "bearer",
        "ping_url",
        "watchdog_ping_url",
        "canary",
        "secret_canary",
        "traceback",
        "stack_trace",
    }
)


def scrub_secret_text(text: str) -> str:
    s = redact_text(str(text or ""))
    for pat, repl in _EXTRA_SECRET_RE:
        s = pat.sub(repl, s)
    return s


def scrub_secrets_deep(obj: Any) -> Any:
    """Recursively redact nested secret keys, tokens, URL credentials, and stack traces."""
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in _SENSITIVE_KEYS_V51 or any(tok in kl for tok in ("secret", "password", "private_key", "passphrase", "bearer", "cookie")):
                if isinstance(v, bool):
                    out[k] = v
                else:
                    out[k] = "[REDACTED]" if v not in (None, "") else v
            elif kl == "code" and isinstance(v, str) and v.strip():
                out[k] = "[REDACTED]"
            else:
                out[k] = scrub_secrets_deep(v)
        return out
    if isinstance(obj, list):
        return [scrub_secrets_deep(item) for item in obj]
    if isinstance(obj, tuple):
        return [scrub_secrets_deep(item) for item in obj]
    if isinstance(obj, str):
        return scrub_secret_text(obj)
    return obj


def _normalize_iso(ts: Optional[str]) -> Optional[str]:
    if not isinstance(ts, str) or not ts.strip():
        return None
    try:
        dt = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return None


def map_freshness_v51(raw_freshness: Optional[str], observed_at: Optional[str], *, ttl_seconds: int = 120) -> Literal_Freshness:
    rf = str(raw_freshness or "").strip().upper()
    if rf == "NOT_APPLICABLE":
        return "NOT_APPLICABLE"
    if rf in {"STALE", "OFFLINE"}:
        return "STALE"
    if rf == "MISSING":
        return "UNKNOWN"
    norm_obs = _normalize_iso(observed_at)
    if norm_obs is None:
        return "UNKNOWN" if rf not in {"FRESH", "ONLINE"} else ("FRESH" if rf == "FRESH" else "UNKNOWN")
    dt = datetime.fromisoformat(norm_obs.replace("Z", "+00:00"))
    age = (datetime.now(timezone.utc) - dt.astimezone(timezone.utc)).total_seconds()
    if age > ttl_seconds:
        return "STALE"
    if rf in {"FRESH", "ONLINE", "PARTIAL", ""}:
        return "FRESH"
    return "UNKNOWN"


Literal_Freshness = str


def map_status_v51(raw_status: Optional[str], data: Any) -> str:
    rs = str(raw_status or "OK").strip().upper()
    if rs in {"OK", "CLEAR", "READ_OK"}:
        if isinstance(data, list) and len(data) == 0:
            return "EMPTY"
        if isinstance(data, dict) and data.get("empty") is True:
            return "EMPTY"
        return "OK"
    if rs == "EMPTY":
        return "EMPTY"
    if rs in {"DENIED", "FORBIDDEN", "UNAUTHORIZED"}:
        return "DENIED"
    if rs in {"UNAVAILABLE", "OFFLINE", "DEGRADED", "INSUFFICIENT_HISTORY", "NOT_CONFIGURED"}:
        return "UNAVAILABLE"
    if rs in {"PARTIAL"}:
        return "OK"
    return "ERROR"


def truncate_bounded_json(data: Optional[Union[Dict[str, Any], List[Any]]], *, max_bytes: int = MAX_MCP_TOOL_RESULT_BYTES - 512) -> Optional[Union[Dict[str, Any], List[Any]]]:
    if data is None:
        return None
    raw = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    if len(raw) <= max_bytes:
        return data
    if isinstance(data, list):
        kept: List[Any] = []
        for item in data:
            cand = kept + [item]
            if len(json.dumps({"items": cand, "truncated": True}, ensure_ascii=False, default=str).encode("utf-8")) > max_bytes:
                break
            kept = cand
        return {"items": kept, "truncated": True, "total_count": len(data)}
    if isinstance(data, dict):
        out: Dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, list) and len(v) > 8:
                out[k] = v[:8]
                out["truncated"] = True
            elif isinstance(v, str) and len(v) > 800:
                out[k] = v[:800] + "..."
                out["truncated"] = True
            else:
                out[k] = v
        encoded = json.dumps(out, ensure_ascii=False, default=str).encode("utf-8")
        if len(encoded) <= max_bytes:
            return out
        return {"summary": scrub_secret_text(json.dumps(out, ensure_ascii=False, default=str)[:800]), "truncated": True}
    return data


def build_tool_evidence_v51(
    *,
    tool: str,
    source: str,
    raw_result: Optional[Dict[str, Any]] = None,
    resource_id: Optional[str] = None,
    observed_at: Optional[str] = None,
    freshness: Optional[str] = None,
    status: Optional[str] = None,
    data: Optional[Union[Dict[str, Any], List[Any]]] = None,
    error_code: Optional[str] = None,
    ttl_seconds: int = 120,
) -> ToolEvidenceV51:
    """Wrap any tool/service output into contract-strict redacted ToolEvidenceV51."""
    base = dict(raw_result or {})
    eff_source = str(base.get("source_id") or source or tool)[:128]
    eff_obs = _normalize_iso(observed_at if observed_at is not None else base.get("observed_at"))
    eff_fresh = map_freshness_v51(freshness if freshness is not None else base.get("freshness"), eff_obs, ttl_seconds=ttl_seconds)
    eff_data_raw = data if data is not None else base.get("data")
    if isinstance(eff_data_raw, dict) and not eff_data_raw and (status or base.get("status")) in {"ERROR", "DENIED", "UNAVAILABLE"}:
        eff_data_raw = None
    scrubbed_data = scrub_secrets_deep(redact_sensitive_payload(eff_data_raw)) if eff_data_raw is not None else None
    if isinstance(scrubbed_data, (dict, list)):
        scrubbed_data = truncate_bounded_json(scrubbed_data)
    eff_status = map_status_v51(status if status is not None else base.get("status"), scrubbed_data)
    eff_err = str(error_code or base.get("error_code") or "")[:128] or None
    if eff_err:
        eff_err = scrub_secret_text(eff_err)

    ev_id = str(base.get("evidence_id") or f"evd51-{uuid.uuid4().hex[:10]}")[:128]
    return ToolEvidenceV51(
        schema_version="1.0",
        evidence_id=ev_id,
        tool=(str(tool or "").strip() or "unknown_tool")[:128],
        source=eff_source,
        resource_id=(str(resource_id)[:128] if resource_id else (str(base.get("entity_id"))[:128] if base.get("entity_id") else None)),
        observed_at=eff_obs,
        freshness=eff_fresh,  # type: ignore[arg-type]
        status=eff_status,  # type: ignore[arg-type]
        data=scrubbed_data,
        error_code=eff_err,
    )

