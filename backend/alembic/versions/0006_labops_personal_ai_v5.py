"""Add LabOps Personal AI V5 additive tables and governance columns (dual SQLite/PostgreSQL).

Revision ID: 0006_labops_personal_ai_v5
Revises: 0005_labops_personal_ai_v4
Create Date: 2026-11-27 15:30:00
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa

revision = "0006_labops_personal_ai_v5"
down_revision = "0005_labops_personal_ai_v4"
branch_labels = None
depends_on = None


def _ensure_index(insp: sa.Inspector, index_name: str, table_name: str, columns: list[str]) -> None:
    existing = {idx.get("name") for idx in insp.get_indexes(table_name)}
    if index_name not in existing:
        op.create_index(index_name, table_name, columns)


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = set(insp.get_table_names())
    false_default = sa.text("false") if bind.dialect.name == "postgresql" else sa.text("0")

    if "v4_action_proposals" in tables:
        existing_cols = {c["name"] for c in insp.get_columns("v4_action_proposals")}
        additive_cols = [
            ("unit_kind", sa.Column("unit_kind", sa.String(length=32), nullable=False, server_default="MUTATION")),
            ("requester_id", sa.Column("requester_id", sa.String(length=128), nullable=True)),
            ("requester_role", sa.Column("requester_role", sa.String(length=32), nullable=True)),
            ("approver_id", sa.Column("approver_id", sa.String(length=128), nullable=True)),
            ("approver_role", sa.Column("approver_role", sa.String(length=32), nullable=True)),
            ("confirmation_mode", sa.Column("confirmation_mode", sa.String(length=32), nullable=False, server_default="CONVERSATIONAL")),
            ("canonical_digest", sa.Column("canonical_digest", sa.String(length=128), nullable=True)),
            ("policy_revision", sa.Column("policy_revision", sa.String(length=64), nullable=False, server_default="v5.0")),
            ("capability_version", sa.Column("capability_version", sa.String(length=64), nullable=False, server_default="1")),
            ("presentation_revision", sa.Column("presentation_revision", sa.Integer(), nullable=False, server_default="0")),
            ("presented_message_ref", sa.Column("presented_message_ref", sa.String(length=160), nullable=True)),
            ("presented_at", sa.Column("presented_at", sa.DateTime(timezone=True), nullable=True)),
            ("delivery_status", sa.Column("delivery_status", sa.String(length=32), nullable=False, server_default="NOT_SENT")),
            ("confirm_scope", sa.Column("confirm_scope", sa.String(length=64), nullable=False, server_default="dm_1_on_1")),
            ("outcome_kind", sa.Column("outcome_kind", sa.String(length=32), nullable=True)),
            ("outcome_verified", sa.Column("outcome_verified", sa.Boolean(), nullable=False, server_default=false_default)),
            ("operation_id", sa.Column("operation_id", sa.String(length=64), nullable=True)),
        ]
        for col_name, col_def in additive_cols:
            if col_name not in existing_cols:
                op.add_column("v4_action_proposals", col_def)

    if "v5_agent_tasks" not in tables:
        op.create_table(
            "v5_agent_tasks",
            sa.Column("task_id", sa.String(length=64), primary_key=True),
            sa.Column("ingress_key", sa.String(length=160), nullable=False, unique=True),
            sa.Column("requester_id", sa.String(length=128), nullable=False),
            sa.Column("requester_role", sa.String(length=32), nullable=False),
            sa.Column("scope_key", sa.String(length=255), nullable=False),
            sa.Column("session_id", sa.String(length=64), nullable=False, server_default=""),
            sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("sanitized_goal", sa.Text(), nullable=False, server_default=""),
            sa.Column("semantic_dto_json", sa.JSON(), nullable=False),
            sa.Column("budget_json", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="RECEIVED"),
            sa.Column("version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("lease_owner", sa.String(length=128), nullable=True),
            sa.Column("lease_until", sa.DateTime(timezone=True), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
    _ensure_index(insp, "ix_v5_tasks_scope_status", "v5_agent_tasks", ["scope_key", "status"])
    _ensure_index(insp, "ix_v5_tasks_requester", "v5_agent_tasks", ["requester_id"])

    if "v5_workflow_steps" not in tables:
        op.create_table(
            "v5_workflow_steps",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column("task_id", sa.String(length=64), nullable=False),
            sa.Column("revision", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("step_id", sa.String(length=64), nullable=False),
            sa.Column("depends_on_json", sa.JSON(), nullable=False),
            sa.Column("kind", sa.String(length=32), nullable=False, server_default="OPERATIONAL_READ"),
            sa.Column("candidate_json", sa.JSON(), nullable=False),
            sa.Column("target_ref_json", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="ANALYZING"),
            sa.Column("approval_unit_id", sa.String(length=64), nullable=True),
            sa.Column("operation_id", sa.String(length=64), nullable=True),
            sa.Column("outcome_ref", sa.Text(), nullable=True),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("task_id", "revision", "step_id", name="uq_v5_step_task_rev_step"),
        )
    _ensure_index(insp, "ix_v5_steps_task_status", "v5_workflow_steps", ["task_id", "status"])

    if "v5_execution_records" not in tables:
        op.create_table(
            "v5_execution_records",
            sa.Column("operation_id", sa.String(length=64), primary_key=True),
            sa.Column("approval_unit_id", sa.String(length=64), nullable=False, unique=True),
            sa.Column("claimed_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("owner_fence", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("dispatch_receipt_json", sa.JSON(), nullable=False),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="CLAIMED"),
            sa.Column("verification_json", sa.JSON(), nullable=False),
            sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
        )
    _ensure_index(insp, "ix_v5_exec_status", "v5_execution_records", ["status"])

    if "v5_evidence_records" not in tables:
        op.create_table(
            "v5_evidence_records",
            sa.Column("evidence_id", sa.String(length=64), primary_key=True),
            sa.Column("task_id", sa.String(length=64), nullable=False),
            sa.Column("scope_key", sa.String(length=255), nullable=False),
            sa.Column("source_type", sa.String(length=32), nullable=False),
            sa.Column("source_id", sa.String(length=128), nullable=False),
            sa.Column("entity_type", sa.String(length=48), nullable=False, server_default="SYSTEM"),
            sa.Column("entity_id", sa.String(length=160), nullable=False, server_default=""),
            sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("retrieved_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("version", sa.String(length=64), nullable=True),
            sa.Column("freshness", sa.String(length=32), nullable=False, server_default="UNKNOWN"),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="OK"),
            sa.Column("authority", sa.String(length=48), nullable=False, server_default="RUNTIME_OBSERVATION"),
            sa.Column("data_redacted_json", sa.JSON(), nullable=False),
            sa.Column("limitations_json", sa.JSON(), nullable=False),
            sa.Column("ttl_expires_at", sa.DateTime(timezone=True), nullable=True),
        )
    _ensure_index(insp, "ix_v5_evidence_task_scope", "v5_evidence_records", ["task_id", "scope_key"])

    if "v5_knowledge_chunks" not in tables:
        op.create_table(
            "v5_knowledge_chunks",
            sa.Column("chunk_id", sa.String(length=96), primary_key=True),
            sa.Column("doc_id", sa.String(length=64), nullable=False),
            sa.Column("doc_version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("content_hash", sa.String(length=128), nullable=False),
            sa.Column("heading", sa.String(length=255), nullable=False, server_default=""),
            sa.Column("content_text", sa.Text(), nullable=False),
            sa.Column("content_normalized", sa.Text(), nullable=False),
            sa.Column("acl_scope", sa.String(length=32), nullable=False, server_default="shared"),
            sa.Column("owner_id", sa.String(length=128), nullable=False, server_default="admin"),
            sa.Column("status", sa.String(length=32), nullable=False, server_default="ACTIVE"),
            sa.Column("reviewed_by", sa.String(length=128), nullable=False, server_default="admin"),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("doc_id", "doc_version", "chunk_id", name="uq_v5_kb_doc_ver_chunk"),
        )
    _ensure_index(insp, "ix_v5_kb_chunk_status_scope", "v5_knowledge_chunks", ["status", "acl_scope"])

    if "v5_admin_decision_audits" not in tables:
        op.create_table(
            "v5_admin_decision_audits",
            sa.Column("id", sa.String(length=64), primary_key=True),
            sa.Column("provider", sa.String(length=32), nullable=False, server_default="zalo"),
            sa.Column("bot_id", sa.String(length=64), nullable=False, server_default="default"),
            sa.Column("inbound_event_id", sa.String(length=160), nullable=False),
            sa.Column("requester_id", sa.String(length=128), nullable=False),
            sa.Column("approver_id", sa.String(length=128), nullable=False),
            sa.Column("unit_id", sa.String(length=64), nullable=False),
            sa.Column("unit_version", sa.Integer(), nullable=False, server_default="1"),
            sa.Column("presented_message_ref", sa.String(length=160), nullable=True),
            sa.Column("canonical_digest", sa.String(length=128), nullable=False),
            sa.Column("policy_revision", sa.String(length=64), nullable=False, server_default="v5.0"),
            sa.Column("semantic_decision", sa.String(length=32), nullable=False),
            sa.Column("evidence_quote_redacted", sa.String(length=500), nullable=False, server_default=""),
            sa.Column("model_route", sa.String(length=128), nullable=False, server_default=""),
            sa.Column("validation_result", sa.String(length=64), nullable=False),
            sa.Column("decision_at", sa.DateTime(timezone=True), nullable=False),
            sa.UniqueConstraint("provider", "bot_id", "inbound_event_id", name="uq_v5_decision_audit_event"),
        )
    _ensure_index(insp, "ix_v5_decision_audit_unit", "v5_admin_decision_audits", ["unit_id", "unit_version"])


def downgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    tables = set(insp.get_table_names())
    for tbl in (
        "v5_admin_decision_audits",
        "v5_knowledge_chunks",
        "v5_evidence_records",
        "v5_execution_records",
        "v5_workflow_steps",
        "v5_agent_tasks",
    ):
        if tbl in tables:
            op.drop_table(tbl)
