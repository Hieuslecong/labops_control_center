"""
LabOps V5.1 Strict Data Contracts aligned to `docs/zeroclaw-v5.1/contracts/*.schema.json`.
Provides RFC 8785 deterministic JSON canonicalization and SHA-256 plan digest helpers.
"""
from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _canonicalize_value(val: Any) -> Any:
    if isinstance(val, dict):
        return {str(k): _canonicalize_value(val[k]) for k in sorted(val.keys(), key=lambda x: str(x))}
    if isinstance(val, (list, tuple)):
        return [_canonicalize_value(v) for v in val]
    if isinstance(val, float):
        if not math.isfinite(val):
            raise ValueError("Non-finite float is prohibited in canonical plan serialization")
        if val == 0.0:
            return 0
        if val.is_integer():
            return int(val)
        return val
    if isinstance(val, datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    return val


def canonical_json_dumps(obj: Any) -> str:
    """RFC 8785-compatible deterministic compact JSON serialization."""
    normalized = _canonicalize_value(obj)
    return json.dumps(normalized, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def compute_plan_sha256(plan_payload: Dict[str, Any]) -> str:
    """Compute SHA-256 over canonical action plan payload (excluding mutable runtime wrapper fields)."""
    return hashlib.sha256(canonical_json_dumps(plan_payload).encode("utf-8")).hexdigest()


class ActionPlanStepV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    step_id: str = Field(min_length=1, max_length=128)
    operation: str = Field(min_length=1, max_length=128)
    target_id: str = Field(min_length=1, max_length=128)
    parameters: Dict[str, Any] = Field(default_factory=dict)
    depends_on: List[str] = Field(default_factory=list, max_length=100)
    precondition_ids: List[str] = Field(default_factory=list, max_length=100)
    postcondition_ids: List[str] = Field(min_length=1)
    compensation_operation: Optional[str] = None

    @field_validator("depends_on", "precondition_ids", "postcondition_ids")
    @classmethod
    def _unique_items(cls, v: List[str]) -> List[str]:
        if len(set(v)) != len(v):
            raise ValueError("Duplicate identifier entries are prohibited")
        for item in v:
            if not isinstance(item, str) or not (1 <= len(item) <= 128):
                raise ValueError("Each dependency/condition identifier must be 1..128 chars")
        return v


class CanonicalActionPlanV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    plan_id: str = Field(min_length=1, max_length=128)
    request_id: str = Field(min_length=1, max_length=128)
    actor_id: str = Field(min_length=1, max_length=128)
    policy_version: str = Field(min_length=1, max_length=128)
    expires_at: str = Field(min_length=1)
    target_versions: Dict[str, str] = Field(min_length=1)
    steps: List[ActionPlanStepV51] = Field(min_length=1, max_length=20)
    impact_summary: str = Field(min_length=1, max_length=4000)
    before_after: Dict[str, Any] = Field(default_factory=dict)
    approval_required: Literal[True] = True

    @field_validator("expires_at")
    @classmethod
    def _validate_iso_datetime(cls, v: str) -> str:
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v

    @field_validator("target_versions")
    @classmethod
    def _validate_target_versions(cls, v: Dict[str, str]) -> Dict[str, str]:
        if not v:
            raise ValueError("target_versions must have at least 1 entry")
        for k, val in v.items():
            if not str(k).strip() or not str(val).strip():
                raise ValueError("target_versions keys and values must be non-empty strings")
        return v

    def to_contract_dict(self) -> Dict[str, Any]:
        return self.model_dump(mode="json")

    def sha256(self) -> str:
        return compute_plan_sha256(self.to_contract_dict())


class ToolEvidenceV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    evidence_id: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    source: str = Field(min_length=1, max_length=128)
    resource_id: Optional[str] = None
    observed_at: Optional[str] = None
    freshness: Literal["FRESH", "STALE", "UNKNOWN", "NOT_APPLICABLE"]
    status: Literal["OK", "EMPTY", "UNAVAILABLE", "DENIED", "ERROR"]
    data: Optional[Union[Dict[str, Any], List[Any]]] = None
    error_code: Optional[str] = None

    @field_validator("observed_at")
    @classmethod
    def _validate_obs_iso(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return None
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v

    def to_contract_dict(self) -> Dict[str, Any]:
        return self.model_dump(mode="json")


class TaskGoalV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    goal_id: str = Field(min_length=1, max_length=128)
    requested_outcome: str = Field(min_length=1, max_length=4000)
    target_id: Optional[str] = None
    status: Literal[
        "VERIFIED",
        "READ_OK",
        "PENDING_APPROVAL",
        "BLOCKED",
        "FAILED",
        "UNKNOWN",
        "PREVIEW_ONLY",
        "CANCELLED",
    ]
    evidence_refs: List[str] = Field(default_factory=list, max_length=100)
    blocker: Optional[str] = None
    next_action: Optional[str] = None

    @field_validator("evidence_refs")
    @classmethod
    def _unique_refs(cls, v: List[str]) -> List[str]:
        if len(set(v)) != len(v):
            raise ValueError("Duplicate evidence_refs are prohibited")
        for ref in v:
            if not isinstance(ref, str) or not (1 <= len(ref) <= 128):
                raise ValueError("evidence_ref must be 1..128 chars")
        return v


class TaskResultV51(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"] = "1.0"
    request_id: str = Field(min_length=1, max_length=128)
    status: Literal[
        "SUCCEEDED",
        "PARTIAL_SUCCESS",
        "PENDING_APPROVAL",
        "BLOCKED",
        "FAILED",
        "UNKNOWN",
        "PREVIEW_ONLY",
        "CANCELLED",
    ]
    goals: List[TaskGoalV51] = Field(min_length=1, max_length=50)
    proposal_id: Optional[str] = None
    execution_id: Optional[str] = None
    observed_at: str = Field(min_length=1)

    @field_validator("observed_at")
    @classmethod
    def _validate_obs(cls, v: str) -> str:
        datetime.fromisoformat(v.replace("Z", "+00:00"))
        return v

    def to_contract_dict(self) -> Dict[str, Any]:
        return self.model_dump(mode="json")

