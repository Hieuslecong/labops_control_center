"""
LabOps Personal AI Agent V4 — Reviewed SkillRegistry, Markdown Knowledge Base,
SSRF Outbound Guard, and Opt-in Admin-Isolated External Connectors.
All external connectors default to disabled (`NOT_CONFIGURED`) and personal connectors
are strictly restricted to verified ADMIN principals.
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
import urllib.parse
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict
from sqlalchemy import delete, select, text

from app.db.models import (
    V4ConnectorStateRecord,
    V4KnowledgeDocumentRecord,
    V4WebhookDeliveryRecord,
    V5KnowledgeChunkRecord,
)
from app.db.session import DatabaseManager
from app.services.assistant_v4.admin_action_catalog import ADMIN_ACTION_CATALOG
from app.services.assistant_v4.config import ExternalConnectorsConfig
from app.services.assistant_v4.event_store import EventEnvelope, EventStoreService, redact_text
from app.services.zalo_assistant.identity_rbac import ZaloPrincipal


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: Optional[datetime]) -> datetime:
    if dt is None:
        return _utcnow()
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class SkillManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    version: int = 1
    purpose: str
    allowed_roles: List[str]
    tool_allowlist: List[str]
    data_classification: str  # internal_infra | general_public | admin_personal
    outbound_domains: List[str] = []
    max_tool_calls: int = 8
    risk_tier: str = "R0"
    enabled: bool = True


class SkillRegistry:
    """Reviewed immutable manifest registry — no autonomous prompt/skill self-install."""

    def __init__(self, connector_cfg: Optional[ExternalConnectorsConfig] = None):
        cfg = connector_cfg or ExternalConnectorsConfig()
        self._skills: Dict[str, SkillManifest] = {
            "labops": SkillManifest(
                name="labops",
                version=2,
                purpose="Giám sát hạ tầng, GPU, CPU/RAM/Disk, jobs, workspaces, sự cố, đơn SSH và toàn bộ thao tác quản trị Web Admin đồng bộ sang Zalo qua xác nhận hiểu đúng & OTP DM 1-1",
                allowed_roles=["ADMIN", "RESEARCHER", "STUDENT"],
                tool_allowlist=[
                    "get_node_status",
                    "get_gpu_metrics",
                    "get_service_health",
                    "get_storage_usage",
                    "get_metric_history",
                    "compare_resource_metrics",
                    "list_incident_history",
                    "list_my_jobs",
                    "get_job",
                    "get_workspace",
                    "get_container_stats",
                    "get_gpu_allocations",
                    "get_member_info",
                    "list_pending_requests",
                    "get_request",
                    "get_group_usage",
                    "get_audit_trail",
                    "get_vpn_status",
                    "search_redacted_logs",
                    "get_repository_scan",
                    "inspect_member_detail",
                    "list_member_ssh_keys",
                    "list_member_vpn_devices",
                    "list_repository_requests",
                    "list_security_scans",
                    "list_jobs_and_processes",
                    "clarify_admin_action",
                    "propose_ack",
                    "propose_resolve",
                    "propose_reject",
                    "propose_approval",
                ] + [f"propose_{aid}" for aid in sorted(ADMIN_ACTION_CATALOG.keys())],
                data_classification="internal_infra",
                enabled=True,
            ),
            "investigation": SkillManifest(
                name="investigation",
                version=1,
                purpose="Điều tra nguyên nhân sự cố có kiểm chứng bằng chứng read-only",
                allowed_roles=["ADMIN", "RESEARCHER"],
                tool_allowlist=["get_node_status", "get_gpu_metrics", "get_metric_history", "list_my_jobs", "get_container_stats", "get_storage_usage", "search_runbooks", "get_runbook_version"],
                data_classification="internal_infra",
                enabled=True,
            ),
            "knowledge": SkillManifest(
                name="knowledge",
                version=1,
                purpose="Tra cứu FAQ SSH/Docker/Conda và runbook đã được duyệt",
                allowed_roles=["ADMIN", "RESEARCHER", "STUDENT"],
                tool_allowlist=["search_runbooks", "get_runbook_version", "search_faq"],
                data_classification="internal_infra",
                enabled=True,
            ),
            "tasks": SkillManifest(
                name="tasks",
                version=1,
                purpose="Quản lý nhắc việc và điều kiện theo dõi watch rule có xác nhận",
                allowed_roles=["ADMIN", "RESEARCHER", "STUDENT"],
                tool_allowlist=["list_my_tasks", "propose_watch_rule", "propose_reminder", "propose_cancel_task"],
                data_classification="internal_infra",
                risk_tier="R1",
                enabled=True,
            ),
            "programming": SkillManifest(
                name="programming",
                version=1,
                purpose="Hỗ trợ lập trình, PyTorch, CUDA và debugging từ văn bản người dùng gửi",
                allowed_roles=["ADMIN", "RESEARCHER", "STUDENT"],
                tool_allowlist=[],
                data_classification="general_public",
                enabled=True,
            ),
            "general": SkillManifest(
                name="general",
                version=1,
                purpose="Hội thoại tự nhiên, tóm tắt, dịch thuật không chạm dữ liệu lab nội bộ",
                allowed_roles=["ADMIN", "RESEARCHER", "STUDENT"],
                tool_allowlist=[],
                data_classification="general_public",
                enabled=True,
            ),
            "research": SkillManifest(
                name="research",
                version=1,
                purpose="Tìm bài báo công khai với nguồn trích dẫn (opt-in)",
                allowed_roles=["ADMIN"],
                tool_allowlist=[],
                data_classification="general_public",
                outbound_domains=list(cfg.allowed_web_domains),
                enabled=bool(cfg.web_search),
            ),
            "github": SkillManifest(
                name="github",
                version=1,
                purpose="Nhận GitHub webhook và đọc repo trong phạm vi cho phép (opt-in)",
                allowed_roles=["ADMIN"],
                tool_allowlist=["get_repository_scan"],
                data_classification="internal_infra",
                outbound_domains=["api.github.com"],
                enabled=bool(cfg.github),
            ),
            "personal_email": SkillManifest(
                name="personal_email",
                version=1,
                purpose="Đọc và tóm tắt email quan trọng của riêng Admin (chỉ đọc, opt-in)",
                allowed_roles=["ADMIN"],
                tool_allowlist=[],
                data_classification="admin_personal",
                enabled=bool(cfg.email),
            ),
            "personal_calendar": SkillManifest(
                name="personal_calendar",
                version=1,
                purpose="Nhắc lịch cá nhân của riêng Admin (chỉ đọc, opt-in)",
                allowed_roles=["ADMIN"],
                tool_allowlist=[],
                data_classification="admin_personal",
                enabled=bool(cfg.calendar),
            ),
            "personal_docs": SkillManifest(
                name="personal_docs",
                version=1,
                purpose="Tra cứu tài liệu cá nhân của riêng Admin (chỉ đọc, opt-in)",
                allowed_roles=["ADMIN"],
                tool_allowlist=[],
                data_classification="admin_personal",
                enabled=bool(cfg.documents),
            ),
        }

    def authorize_skill(self, skill_name: str, principal: ZaloPrincipal) -> SkillManifest:
        if skill_name not in self._skills:
            raise LookupError(f"Unknown skill '{skill_name}'")
        sk = self._skills[skill_name]
        if not principal.is_authorized or principal.role.upper() not in set(sk.allowed_roles):
            raise PermissionError(f"Role '{principal.role}' is not authorized for skill '{skill_name}'")
        if not sk.enabled:
            raise RuntimeError(f"CONNECTOR_NOT_CONFIGURED: Skill '{skill_name}' hiện đang tắt (opt-in disabled).")
        return sk

    def list_manifests(self, principal: ZaloPrincipal) -> List[Dict[str, Any]]:
        out = []
        for sk in self._skills.values():
            if principal.is_admin or principal.role.upper() in set(sk.allowed_roles):
                out.append(sk.model_dump())
        return out


DEFAULT_KNOWLEDGE_DOCS = [
    {
        "doc_id": "kb-ssh-docker-guide-v1",
        "title": "Hướng dẫn kết nối WireGuard VPN & SSH vào Workspace Lab AIoT",
        "scope": "shared",
        "tags": ["ssh", "vpn", "wireguard", "docker", "vscode"],
        "content": (
            "1. Bật WireGuard tunnel trước khi kết nối SSH.\n"
            "2. Sinh viên/Researcher dùng cổng SSH riêng được cấp phát (ssh -p <port> <user>@192.168.167.251).\n"
            "3. Không mount docker.sock hoặc chạy sudo trong workspace.\n"
            "4. Dùng `gitaiot clone <url>` để gửi yêu cầu quét Repository Guard trước khi nạp mã nguồn mới."
        ),
    },
    {
        "doc_id": "kb-cuda-oom-runbook-v1",
        "title": "Xử lý lỗi CUDA Out of Memory và tối ưu VRAM A30 24GB",
        "scope": "shared",
        "tags": ["cuda", "oom", "vram", "pytorch", "gpu"],
        "content": (
            "1. Kiểm tra VRAM còn trống bằng lệnh `/gpu` hoặc `/status`.\n"
            "2. Giảm `batch_size`, bật gradient accumulation hoặc mixed precision (`torch.amp`).\n"
            "3. Tránh để tiến trình Python cũ giữ VRAM sau khi script dừng; kiểm tra `/myjobs`."
        ),
    },
    {
        "doc_id": "kb-admin-incident-runbook-v1",
        "title": "Quy trình Admin xử lý node OFFLINE và Repository Guard cảnh báo",
        "scope": "admin",
        "tags": ["admin", "rack", "repository_guard", "incident"],
        "content": (
            "1. Khi Rack offline: xác minh heartbeat, kiểm tra kết nối mạng nội bộ và trạng thái labops-agent.\n"
            "2. Khi Repository Guard cảnh báo finding/failed: kiểm tra Trung tâm An ninh /dashboard/security trước khi Approve hoặc Rescan."
        ),
    },
]


def _normalize_vn_for_search(text_val: str) -> str:
    import re
    import unicodedata

    raw = str(text_val or "").replace("đ", "d").replace("Đ", "D")
    nfd = unicodedata.normalize("NFD", raw)
    stripped = "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn").lower()
    return " ".join(re.findall(r"[a-z0-9_.:/-]+", stripped))


def chunk_markdown_document(
    *,
    doc_id: str,
    version: int,
    title: str,
    content_markdown: str,
    max_chunk_chars: int = 550,
) -> List[Dict[str, Any]]:
    """Split markdown into heading/paragraph semantic chunks preserving exact tokens and location."""
    lines = str(content_markdown or "").splitlines()
    sections: List[tuple[str, List[str]]] = []
    cur_heading = title.strip()
    cur_buf: List[str] = []

    for line in lines:
        s = line.strip()
        if s.startswith("#"):
            if cur_buf:
                sections.append((cur_heading, cur_buf))
                cur_buf = []
            cur_heading = s.lstrip("#").strip() or title.strip()
        elif not s and len("\n".join(cur_buf)) >= max_chunk_chars // 2:
            sections.append((cur_heading, cur_buf))
            cur_buf = []
        elif s:
            cur_buf.append(line)
    if cur_buf:
        sections.append((cur_heading, cur_buf))
    if not sections:
        sections = [(title.strip(), [content_markdown or ""])]

    chunks: List[Dict[str, Any]] = []
    idx = 0
    for heading, para_lines in sections:
        block = "\n".join(para_lines).strip()
        if not block:
            continue
        start = 0
        while start < len(block):
            end = min(len(block), start + max_chunk_chars)
            if end < len(block):
                cut = block.rfind("\n", start, end)
                if cut <= start + int(max_chunk_chars * 0.35):
                    cut = block.rfind(" ", start, end)
                if cut > start:
                    end = cut
            part = block[start:end].strip()
            start = end
            if not part:
                continue
            idx += 1
            cid = f"{doc_id}:v{version}:c{idx}"
            full_for_norm = f"{title} {heading} {part}"
            chunks.append(
                {
                    "chunk_id": cid,
                    "doc_id": doc_id,
                    "doc_version": version,
                    "heading": heading[:255],
                    "content_text": part,
                    "content_normalized": _normalize_vn_for_search(full_for_norm),
                    "content_hash": hashlib.sha256(f"{heading}\n{part}".encode("utf-8")).hexdigest(),
                }
            )
    return chunks


class KnowledgeBaseService:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self._fts5_supported: Optional[bool] = None

    def supports_sqlite_fts5(self) -> bool:
        if self._fts5_supported is not None:
            return self._fts5_supported
        dialect = getattr(getattr(self.db, "engine", None), "dialect", None)
        if not dialect or dialect.name != "sqlite":
            self._fts5_supported = False
            return False
        try:
            with self.db.engine.connect() as conn:
                conn.exec_driver_sql(
                    "CREATE VIRTUAL TABLE IF NOT EXISTS v5_kb_chunks_fts "
                    "USING fts5(chunk_id UNINDEXED, doc_id UNINDEXED, content_norm, content_exact)"
                )
                conn.commit()
            self._fts5_supported = True
        except Exception:
            self._fts5_supported = False
        return self._fts5_supported

    def _index_document_chunks_in_session(self, session, doc: V4KnowledgeDocumentRecord) -> int:
        session.execute(delete(V5KnowledgeChunkRecord).where(V5KnowledgeChunkRecord.doc_id == doc.doc_id))
        if doc.status != "ACTIVE":
            return 0
        chunks = chunk_markdown_document(
            doc_id=doc.doc_id,
            version=int(doc.version or 1),
            title=doc.title,
            content_markdown=doc.content_markdown,
        )
        now = _utcnow()
        for ch in chunks:
            session.add(
                V5KnowledgeChunkRecord(
                    chunk_id=ch["chunk_id"],
                    doc_id=doc.doc_id,
                    doc_version=int(doc.version or 1),
                    content_hash=ch["content_hash"],
                    heading=ch["heading"],
                    content_text=ch["content_text"],
                    content_normalized=ch["content_normalized"],
                    acl_scope=doc.scope,
                    owner_id=doc.owner_id,
                    status="ACTIVE",
                    reviewed_by=doc.reviewed_by,
                    updated_at=now,
                )
            )
        return len(chunks)

    def _sync_fts5_for_doc(self, doc_id: str, chunks: Optional[List[Dict[str, Any]]] = None) -> None:
        if not self.supports_sqlite_fts5():
            return
        try:
            with self.db.engine.begin() as conn:
                conn.execute(text("DELETE FROM v5_kb_chunks_fts WHERE doc_id = :did"), {"did": doc_id})
                for ch in chunks or []:
                    conn.execute(
                        text(
                            "INSERT INTO v5_kb_chunks_fts(chunk_id, doc_id, content_norm, content_exact) "
                            "VALUES (:cid, :did, :cnorm, :cext)"
                        ),
                        {
                            "cid": ch["chunk_id"],
                            "did": doc_id,
                            "cnorm": ch["content_normalized"],
                            "cext": f"{ch['heading']} {ch['content_text']}",
                        },
                    )
        except Exception:
            pass

    def bootstrap_defaults(self) -> int:
        now = _utcnow()
        inserted = 0
        to_fts: List[tuple[str, List[Dict[str, Any]]]] = []
        with self.db.session_scope() as session:
            for item in DEFAULT_KNOWLEDGE_DOCS:
                existing = session.get(V4KnowledgeDocumentRecord, item["doc_id"])
                if existing is None:
                    h = hashlib.sha256(item["content"].encode("utf-8")).hexdigest()
                    existing = V4KnowledgeDocumentRecord(
                        doc_id=item["doc_id"],
                        title=item["title"],
                        owner_id="admin",
                        scope=item["scope"],
                        source="reviewed_baseline",
                        version=1,
                        reviewed_by="admin",
                        status="ACTIVE",
                        content_markdown=item["content"],
                        content_hash=h,
                        tags_json=item["tags"],
                        created_at=now,
                        updated_at=now,
                    )
                    session.add(existing)
                    session.flush()
                    inserted += 1
                existing_chunks = session.execute(
                    select(V5KnowledgeChunkRecord.chunk_id).where(
                        V5KnowledgeChunkRecord.doc_id == existing.doc_id,
                        V5KnowledgeChunkRecord.doc_version == int(existing.version or 1),
                    )
                ).scalars().all()
                if not existing_chunks and existing.status == "ACTIVE":
                    self._index_document_chunks_in_session(session, existing)
                    to_fts.append(
                        (
                            existing.doc_id,
                            chunk_markdown_document(
                                doc_id=existing.doc_id,
                                version=int(existing.version or 1),
                                title=existing.title,
                                content_markdown=existing.content_markdown,
                            ),
                        )
                    )
        for did, chs in to_fts:
            self._sync_fts5_for_doc(did, chs)
        return inserted

    def upsert_document(
        self,
        *,
        doc_id: str,
        title: str,
        content_markdown: str,
        scope: str = "shared",
        owner_id: str = "admin",
        reviewed_by: str = "admin",
        tags: Optional[List[str]] = None,
        status: str = "ACTIVE",
        source: str = "reviewed_runbook",
    ) -> Dict[str, Any]:
        """Idempotently upsert reviewed KB doc, bump version on hash change, and reindex chunks."""
        now = _utcnow()
        new_hash = hashlib.sha256(str(content_markdown or "").encode("utf-8")).hexdigest()
        reindexed_chunks: List[Dict[str, Any]] = []
        with self.db.session_scope() as session:
            doc = session.get(V4KnowledgeDocumentRecord, doc_id)
            if doc is None:
                doc = V4KnowledgeDocumentRecord(
                    doc_id=doc_id,
                    title=title,
                    owner_id=owner_id,
                    scope=scope,
                    source=source,
                    version=1,
                    reviewed_by=reviewed_by,
                    status=status,
                    content_markdown=content_markdown,
                    content_hash=new_hash,
                    tags_json=list(tags or []),
                    created_at=now,
                    updated_at=now,
                )
                session.add(doc)
            else:
                if doc.content_hash != new_hash or doc.title != title or doc.status != status or doc.scope != scope:
                    doc.version = int(doc.version or 1) + 1
                doc.title = title
                doc.scope = scope
                doc.owner_id = owner_id
                doc.reviewed_by = reviewed_by
                doc.status = status
                doc.content_markdown = content_markdown
                doc.content_hash = new_hash
                if tags is not None:
                    doc.tags_json = list(tags)
                doc.updated_at = now
                if status != "ACTIVE":
                    doc.revoked_at = now
            session.flush()
            self._index_document_chunks_in_session(session, doc)
            if doc.status == "ACTIVE":
                reindexed_chunks = chunk_markdown_document(
                    doc_id=doc.doc_id,
                    version=int(doc.version),
                    title=doc.title,
                    content_markdown=doc.content_markdown,
                )
            res = {"doc_id": doc.doc_id, "version": int(doc.version), "status": doc.status, "chunks_indexed": len(reindexed_chunks)}
        self._sync_fts5_for_doc(doc_id, reindexed_chunks)
        return res

    def revoke_document(self, doc_id: str) -> bool:
        now = _utcnow()
        with self.db.session_scope() as session:
            doc = session.get(V4KnowledgeDocumentRecord, doc_id)
            if doc is None:
                return False
            doc.status = "REVOKED"
            doc.revoked_at = now
            doc.updated_at = now
            session.execute(delete(V5KnowledgeChunkRecord).where(V5KnowledgeChunkRecord.doc_id == doc_id))
        self._sync_fts5_for_doc(doc_id, [])
        return True

    @staticmethod
    def _is_doc_acl_allowed(scope: str, owner_id: str, principal: ZaloPrincipal) -> bool:
        if not principal.is_authorized:
            return False
        sc = str(scope or "").lower()
        if sc == "admin":
            return bool(principal.is_admin)
        if sc == "shared":
            return True
        # Private/personal docs belong strictly to owner
        return owner_id == principal.username

    def get_document(self, doc_id: str, principal: ZaloPrincipal) -> Optional[Dict[str, Any]]:
        with self.db.session_scope() as session:
            d = session.get(V4KnowledgeDocumentRecord, doc_id)
            if d is None or d.status != "ACTIVE":
                return None
            if not self._is_doc_acl_allowed(d.scope, d.owner_id, principal):
                raise PermissionError("Bạn không có quyền truy cập tài liệu này.")
            return {
                "doc_id": d.doc_id,
                "title": d.title,
                "scope": d.scope,
                "version": int(d.version),
                "reviewed_by": d.reviewed_by,
                "updated_at": _as_utc(d.updated_at).isoformat(),
                "content": d.content_markdown,
            }

    def search_chunks(
        self,
        query: str,
        principal: ZaloPrincipal,
        *,
        limit: int = 5,
        cursor: int = 0,
        max_total_chars: int = 3000,
    ) -> Dict[str, Any]:
        """Canonical ACL-first, diacritic-normalized + exact-identifier ranked chunk search (R02/R03)."""
        raw_q = str(query or "").strip()
        exact_tokens = [t.lower() for t in raw_q.split() if len(t) >= 2]
        norm_q = _normalize_vn_for_search(raw_q)
        norm_terms = [t for t in norm_q.split() if t]

        with self.db.session_scope() as session:
            active_docs = session.execute(
                select(V4KnowledgeDocumentRecord).where(V4KnowledgeDocumentRecord.status == "ACTIVE")
            ).scalars().all()
            allowed_docs: Dict[str, V4KnowledgeDocumentRecord] = {
                d.doc_id: d for d in active_docs if self._is_doc_acl_allowed(d.scope, d.owner_id, principal)
            }
            if not allowed_docs:
                return {"results": [], "total_authorized": 0, "next_cursor": None}

            # Ensure chunks exist for active docs (handles legacy direct inserts cleanly)
            chunks = session.execute(
                select(V5KnowledgeChunkRecord).where(
                    V5KnowledgeChunkRecord.doc_id.in_(list(allowed_docs.keys())),
                    V5KnowledgeChunkRecord.status == "ACTIVE",
                )
            ).scalars().all()

            ranked: List[tuple[int, int, str, str, int, str]] = []
            for ch in chunks:
                doc = allowed_docs.get(ch.doc_id)
                if doc is None or int(ch.doc_version) != int(doc.version):
                    continue
                hay_exact = f"{doc.title}\n{ch.heading}\n{ch.content_text}".lower()
                hay_norm = ch.content_normalized
                score = 0
                for tok in exact_tokens:
                    if tok in hay_exact:
                        score += 4 if ("_" in tok or "-" in tok or tok.isdigit()) else 2
                for nt in norm_terms:
                    if nt in hay_norm:
                        score += 2 if nt in _normalize_vn_for_search(ch.heading) else 1
                if not exact_tokens and not norm_terms:
                    score = 1
                if score > 0:
                    ranked.append(
                        (
                            score,
                            int(doc.version),
                            doc.doc_id,
                            ch.chunk_id,
                            len(ch.content_text),
                            ch.content_text,
                        )
                    )
            ranked.sort(key=lambda x: (x[0], x[1]), reverse=True)
            total = len(ranked)
            page = ranked[cursor : cursor + limit]
            out_items: List[Dict[str, Any]] = []
            used_chars = 0
            chunk_map = {ch.chunk_id: ch for ch in chunks}
            for score, ver, did, cid, _, text_val in page:
                if used_chars + len(text_val) > max_total_chars and out_items:
                    break
                used_chars += len(text_val)
                doc = allowed_docs[did]
                ch_obj = chunk_map[cid]
                out_items.append(
                    {
                        "doc_id": did,
                        "chunk_id": cid,
                        "title": doc.title,
                        "section": ch_obj.heading,
                        "scope": doc.scope,
                        "version": ver,
                        "reviewed_by": doc.reviewed_by,
                        "updated_at": _as_utc(doc.updated_at).isoformat(),
                        "content_hash": ch_obj.content_hash,
                        "snippet": text_val,
                        "score": score,
                    }
                )
            next_c = cursor + len(out_items) if (cursor + len(out_items)) < total else None
            return {"results": out_items, "total_authorized": total, "next_cursor": next_c}

    def search(self, query: str, principal: ZaloPrincipal, *, limit: int = 5) -> List[Dict[str, Any]]:
        return self.search_chunks(query, principal, limit=limit).get("results", [])

    def reindex_all(self) -> Dict[str, Any]:
        """Bootstrap baseline docs if missing and reindex all ACTIVE documents + FTS5 chunks."""
        self.bootstrap_defaults()
        docs_reindexed = 0
        chunks_reindexed = 0
        to_fts: List[tuple[str, List[Dict[str, Any]]]] = []
        with self.db.session_scope() as session:
            active_docs = session.execute(
                select(V4KnowledgeDocumentRecord).where(V4KnowledgeDocumentRecord.status == "ACTIVE")
            ).scalars().all()
            for doc in active_docs:
                cnt = self._index_document_chunks_in_session(session, doc)
                docs_reindexed += 1
                chunks_reindexed += cnt
                to_fts.append(
                    (
                        doc.doc_id,
                        chunk_markdown_document(
                            doc_id=doc.doc_id,
                            version=int(doc.version or 1),
                            title=doc.title,
                            content_markdown=doc.content_markdown,
                        ),
                    )
                )
        for did, chs in to_fts:
            self._sync_fts5_for_doc(did, chs)
        health = self.get_index_health()
        return {
            **health,
            "reindexed": True,
            "documents_reindexed": docs_reindexed,
            "chunks_reindexed": chunks_reindexed,
        }

    def get_index_health(self) -> Dict[str, Any]:
        with self.db.session_scope() as session:
            active_docs = len(
                session.execute(
                    select(V4KnowledgeDocumentRecord.doc_id).where(V4KnowledgeDocumentRecord.status == "ACTIVE")
                ).scalars().all()
            )
            active_chunks = len(
                session.execute(
                    select(V5KnowledgeChunkRecord.chunk_id).where(V5KnowledgeChunkRecord.status == "ACTIVE")
                ).scalars().all()
            )
        return {
            "active_documents": active_docs,
            "active_docs": active_docs,
            "active_chunks": active_chunks,
            "total_chunks": active_chunks,
            "sqlite_fts5_enabled": self.supports_sqlite_fts5(),
            "status": "HEALTHY" if active_docs == 0 or active_chunks > 0 else "NEEDS_REINDEX",
        }


class SSRFBlockedError(PermissionError):
    pass


class SafeOutboundGuard:
    """Validates external URLs against scheme, domain allowlist, DNS resolution, private/mapped IPs, and redirect safety."""

    _BLOCKED_NETS = (
        ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT
        ipaddress.ip_network("198.18.0.0/15"),   # Benchmark testing
        ipaddress.ip_network("64:ff9b::/96"),    # NAT64 well-known
        ipaddress.ip_network("64:ff9b:1::/48"),  # NAT64 local-use
        ipaddress.ip_network("fc00::/7"),        # IPv6 Unique Local
        ipaddress.ip_network("fe80::/10"),       # IPv6 Link-Local
    )

    @classmethod
    def _is_forbidden_ip(cls, ip_str: str) -> bool:
        cleaned = str(ip_str or "").strip()
        if not cleaned or "%" in cleaned:
            return True
        try:
            ip = ipaddress.ip_address(cleaned)
            if isinstance(ip, ipaddress.IPv6Address):
                if ip.ipv4_mapped is not None and cls._is_forbidden_ip(str(ip.ipv4_mapped)):
                    return True
                if ip.sixtofour is not None and cls._is_forbidden_ip(str(ip.sixtofour)):
                    return True
                if ip.teredo is not None:
                    if cls._is_forbidden_ip(str(ip.teredo[0])) or cls._is_forbidden_ip(str(ip.teredo[1])):
                        return True
            if any(ip in net for net in cls._BLOCKED_NETS if ip.version == net.version):
                return True
            return (
                (not ip.is_global)
                or ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
            )
        except ValueError:
            return True

    @classmethod
    def validate_url(cls, raw_url: str, *, allowed_domains: List[str], resolver_fn=None) -> str:
        parsed = urllib.parse.urlparse(str(raw_url or "").strip())
        if parsed.scheme.lower() != "https":
            raise SSRFBlockedError("Chỉ cho phép HTTPS outbound.")
        host = (parsed.hostname or "").lower().rstrip(".")
        if not host:
            raise SSRFBlockedError("Thiếu hostname.")
        if parsed.port not in (None, 443):
            raise SSRFBlockedError("Chỉ cho phép cổng HTTPS 443.")
        if parsed.username or parsed.password:
            raise SSRFBlockedError("Cấm nhúng thông tin đăng nhập trong URL.")

        allowed_norm = {d.lower().lstrip(".") for d in allowed_domains if d.strip()}
        if not any(host == d or host.endswith(f".{d}") for d in allowed_norm):
            raise SSRFBlockedError(f"Domain '{host}' không nằm trong outbound allowlist.")

        # Direct IP literal check
        try:
            ipaddress.ip_address(host.split("%", 1)[0])
            raise SSRFBlockedError("Không cho phép truy cập trực tiếp qua IP literal.")
        except ValueError:
            pass

        # DNS resolution check (guards DNS rebinding to internal RFC1918/IPv6-mapped/CGNAT/NAT64)
        try:
            infos = resolver_fn(host) if resolver_fn else socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            if not infos:
                raise SSRFBlockedError("DNS resolution trả về rỗng.")
            for info in infos:
                addr = info[4][0] if isinstance(info, (list, tuple)) and len(info) >= 5 else str(info)
                if cls._is_forbidden_ip(addr):
                    raise SSRFBlockedError(f"Blocked internal/private resolved IP: {addr}")
        except SSRFBlockedError:
            raise
        except Exception as exc:
            raise SSRFBlockedError(f"DNS verification failed: {exc}") from exc

        return parsed.geturl()

    @classmethod
    def fetch_safe_url(
        cls,
        raw_url: str,
        *,
        allowed_domains: List[str],
        max_redirects: int = 3,
        timeout: float = 10.0,
        max_bytes: int = 65536,
        resolver_fn=None,
        client_factory=None,
    ) -> Dict[str, Any]:
        """Fetch an HTTPS URL with follow_redirects=False and validate every 3xx hop against SSRF."""
        import httpx

        bounded_timeout = max(0.5, min(float(timeout), 30.0))
        current_url = cls.validate_url(raw_url, allowed_domains=allowed_domains, resolver_fn=resolver_fn)
        redirects_followed = 0
        factory = client_factory or (lambda: httpx.Client(follow_redirects=False, timeout=bounded_timeout))

        with factory() as client:
            while True:
                resp = client.get(current_url)
                status = int(getattr(resp, "status_code", 0))
                if status in {301, 302, 303, 307, 308}:
                    location = (resp.headers.get("location") or resp.headers.get("Location") or "").strip()
                    if not location:
                        raise SSRFBlockedError("Redirect response missing Location header.")
                    if redirects_followed >= max_redirects:
                        raise SSRFBlockedError(f"Exceeded maximum redirects ({max_redirects}).")
                    next_url = urllib.parse.urljoin(current_url, location)
                    current_url = cls.validate_url(next_url, allowed_domains=allowed_domains, resolver_fn=resolver_fn)
                    redirects_followed += 1
                    continue
                body = getattr(resp, "text", "") or ""
                return {
                    "status_code": status,
                    "final_url": current_url,
                    "redirects": redirects_followed,
                    "timeout_s": bounded_timeout,
                    "body_redacted": redact_text(body[:max_bytes]),
                }


class ConnectorsService:
    """Manages opt-in Admin-isolated connectors and verified GitHub webhooks."""

    CONNECTOR_TYPES = ("github", "web_search", "personal_email", "personal_calendar", "personal_docs")

    def __init__(self, db_manager: DatabaseManager, *, cfg: Optional[ExternalConnectorsConfig] = None):
        self.db = db_manager
        self.cfg = cfg or ExternalConnectorsConfig()
        self.timeout_s = max(1.0, min(float(getattr(self.cfg, "request_timeout_s", 10.0)), 60.0))
        self.events = EventStoreService(db_manager)

    def get_connector_statuses(self, principal: ZaloPrincipal) -> List[Dict[str, Any]]:
        if not principal.is_admin:
            raise PermissionError("Chỉ Admin được phép xem trạng thái kết nối mở rộng.")
        enabled_map = {
            "github": self.cfg.github,
            "web_search": self.cfg.web_search,
            "personal_email": self.cfg.email,
            "personal_calendar": self.cfg.calendar,
            "personal_docs": self.cfg.documents,
        }
        with self.db.session_scope() as session:
            rows = {r.connector_id: r for r in session.execute(select(V4ConnectorStateRecord)).scalars().all()}
            out = []
            for ctype in self.CONNECTOR_TYPES:
                r = rows.get(ctype)
                is_en = enabled_map.get(ctype, False)
                out.append(
                    {
                        "connector_id": ctype,
                        "enabled": is_en,
                        "status": (r.status if (r and is_en) else "NOT_CONFIGURED"),
                        "owner_scope": "ADMIN_ONLY" if ctype.startswith("personal_") else "ADMIN_LAB",
                        "request_timeout_s": self.timeout_s,
                        "last_success_at": _as_utc(r.last_success_at).isoformat() if (r and r.last_success_at) else None,
                        "last_error": redact_text(r.last_error or "") if (r and r.last_error) else None,
                    }
                )
            return out

    def query_personal_connector(self, connector_type: str, principal: ZaloPrincipal) -> Dict[str, Any]:
        if not principal.is_admin:
            raise PermissionError("FORBIDDEN: Kết nối cá nhân (email/lịch/tài liệu) chỉ dành riêng cho Admin.")
        flag_map = {
            "personal_email": self.cfg.email,
            "personal_calendar": self.cfg.calendar,
            "personal_docs": self.cfg.documents,
            "web_search": self.cfg.web_search,
            "github": self.cfg.github,
        }
        if not flag_map.get(connector_type, False):
            return {"status": "NOT_CONFIGURED", "connector": connector_type, "message": f"Connector '{connector_type}' chưa được kích hoạt hoặc chưa cấu hình xác thực."}
        return {"status": "NOT_CONFIGURED", "connector": connector_type, "message": "Adapter đang ở chế độ đọc an toàn và chưa có token kết nối bên ngoài."}

    def ingest_github_webhook(
        self,
        *,
        delivery_id: str,
        event_name: str,
        signature_header: str,
        webhook_secret: str,
        raw_body: bytes,
    ) -> Dict[str, Any]:
        if not self.cfg.github:
            raise RuntimeError("CONNECTOR_DISABLED: GitHub connector đang tắt.")
        if not delivery_id or not webhook_secret:
            raise PermissionError("MISSING_DELIVERY_OR_SECRET")

        expected_sig = "sha256=" + hmac.new(webhook_secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected_sig, str(signature_header or "").strip()):
            raise PermissionError("INVALID_GITHUB_SIGNATURE")

        payload = json.loads(raw_body.decode("utf-8"))
        repo_full = str((payload.get("repository") or {}).get("full_name") or "")
        allowed = {r.lower() for r in self.cfg.allowed_github_repos if r.strip()}
        if allowed and repo_full.lower() not in allowed:
            raise PermissionError(f"Repository '{repo_full}' không nằm trong allowlist.")

        ev_map = {
            "workflow_run": "github.action_failed",
            "pull_request": "github.review_requested",
            "issues": "github.issue_assigned",
        }
        mapped_ev = ev_map.get(event_name)
        now = _utcnow()
        with self.db.session_scope() as session:
            dup = session.execute(
                select(V4WebhookDeliveryRecord).where(
                    V4WebhookDeliveryRecord.connector_id == "github",
                    V4WebhookDeliveryRecord.delivery_id == delivery_id,
                )
            ).scalar_one_or_none()
            if dup is not None:
                return {"accepted": True, "duplicate": True, "delivery_id": delivery_id}

            session.add(
                V4WebhookDeliveryRecord(
                    id=f"wh4-{uuid.uuid4().hex[:12]}",
                    connector_id="github",
                    delivery_id=delivery_id,
                    event_type=event_name,
                    signature_verified=True,
                    status="ACCEPTED",
                    received_at=now,
                )
            )
            if mapped_ev:
                from app.services.assistant_v4.event_store import insert_event_in_session

                insert_event_in_session(
                    session,
                    EventEnvelope(
                        source="github",
                        source_event_id=f"gh:{delivery_id}",
                        event_type=mapped_ev,
                        scope_type="admin",
                        scope_id="admin",
                        resource_id=repo_full or delivery_id,
                        occurred_at=now,
                        observed_at=now,
                        payload={"repository": repo_full, "github_event": event_name, "action": payload.get("action")},
                    ),
                )
        return {"accepted": True, "duplicate": False, "delivery_id": delivery_id, "event": mapped_ev}
