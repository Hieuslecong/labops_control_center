"""Server-owned narrow admin intent resolution; produces drafts, never executes writes."""
from __future__ import annotations

import re
import time
from typing import Any, Optional

from app.services.assistant_v5.operations_intel import normalize_vi_text
from app.services.assistant_v5.runtime.base import TurnResult

SSH_OPERATIONS = frozenset({"approve_ssh_request", "reject_ssh_request", "request_info_ssh_request"})


def _decision_prefix(text: str) -> str:
    return re.split(r"\bvì\b|\bvới lý do\b|\blý do\s*:", text, maxsplit=1, flags=re.IGNORECASE)[0]


def ambiguous_ssh_decision(text: str) -> bool:
    prefix = _decision_prefix(text)
    norm = normalize_vi_text(prefix)
    if not any(p in norm for p in ("ssh", "don ", "ho so", "bo sung")):
        return False
    explicit_no_gpu = any(p in norm for p in ("chi cap ssh", "khong cap gpu", "khong kem gpu"))
    hard_ambig = (
        "khong duyet", "dung duyet", "chua duyet", "khoan", "khong tu choi", "dung tu choi",
        "khong chap nhan", "dung chap nhan", "chua chap nhan", "co nen duyet", "co nen cap",
        "co nen chap nhan", "co nen tu choi", "duyet duoc khong", "chap nhan duoc khong",
        "co duyet", "duoc ko", "duoc khong",
    )
    if explicit_no_gpu and not ("?" in prefix or any(p in norm for p in hard_ambig)):
        return False
    return "?" in prefix or any(p in norm for p in hard_ambig + ("khong cap", "dung cap", "chua cap"))


def ssh_decision_operation(text: str) -> Optional[str]:
    norm = normalize_vi_text(_decision_prefix(text))
    if ambiguous_ssh_decision(text):
        return None
    if (
        any(p in norm for p in ("tu choi don", "tu choi ssh", "tu choi hai don", "tu choi 2 don", "tu choi cac don", "reject ssh"))
        or re.search(r"\btu choi\b.*\b(?:ssh|sshreq-|sreq-|req-|don\b)", norm)
    ):
        return "reject_ssh_request"
    if ("yeu cau" in norm and "bo sung" in norm) or ("bo sung ho so" in norm):
        return "request_info_ssh_request"
    if (
        any(
            p in norm
            for p in (
                "duyet don", "duyet ssh", "chap thuan ssh", "chap thuan don",
                "chap nhan ssh", "chap nhan don", "chi cap ssh",
                "duyet hai don", "duyet 2 don", "chap nhan hai don", "chap nhan 2 don",
                "duyet cac don", "chap nhan cac don",
            )
        )
        or re.search(r"\b(?:duyet|chap nhan|chap thuan)\b.*\b(?:ssh|sshreq-|sreq-|req-|don\b)", norm)
    ) and not any(p in norm for p in ("co duyet", "duyet duoc", "duoc khong", "cho xem")):
        return "approve_ssh_request"
    return None


def extract_raw_admin_reason(text: str, previous_reason: Optional[str] = None) -> Optional[str]:
    """Take a slice of the original input. Never normalize, redact, summarize or truncate it."""
    norm = normalize_vi_text(text)
    if "ly do toi vua cung cap" in norm or "ly do vua cung cap" in norm:
        return previous_reason
    match = re.search(r"(?:\bvì\s+|\bvới lý do\s*:?\s*|\blý do\s*:\s*|\breason\s*:\s*)", text, re.IGNORECASE)
    if match:
        return text[match.end():]
    if ssh_decision_operation(text) == "request_info_ssh_request":
        match = re.search(r"\bbổ sung\b", text, re.IGNORECASE)
        if match:
            return text[match.start():]
    return None


def bind_trusted_ssh_reasons(arguments: dict, text: str, context: dict) -> dict:
    """Replace model-authored administrative reasons with the server's raw-input slice."""
    text = context.get("raw_admin_input", text)
    out = dict(arguments)
    steps = [dict(s) for s in (out.get("steps") or [])]
    single = not steps
    if single and out.get("operation"):
        steps = [out]
    used = False
    for step in steps:
        op = step.get("operation")
        if op not in SSH_OPERATIONS:
            continue
        raw_reason = extract_raw_admin_reason(text, context.get("last_admin_reason"))
        if op != "approve_ssh_request" and not (raw_reason or "").strip():
            raise ValueError("Cần Admin cung cấp lý do nguyên văn trước khi lập phương án.")
        if not single:
            step.pop("reason", None)
            step.pop("note", None)
        params = dict(step.get("parameters") or {})
        params.pop("note", None)
        params["reason"] = raw_reason or ""
        step["parameters"] = params
        used = True
    if not single:
        out["steps"] = steps
    if used:
        out.pop("note", None)
        out["reason"] = extract_raw_admin_reason(text, context.get("last_admin_reason")) or ""
    return out


def ambiguous_process_decision(text: str) -> bool:
    prefix = _decision_prefix(text)
    norm = normalize_vi_text(prefix)
    if not any(
        p in norm
        for p in ("kill", "tien trinh", "process", "ollama", "python", "bash", "nodejs", "node.js", "vllm", "jupyter", "pid", "sigkill")
    ) and not re.search(r"\b(?:dung|kill|tat)\s+node\s+cua\b", norm):
        return False
    return ("?" in prefix and any(p in norm for p in ("kill", "dung ", "tat pid", "tat tien trinh", "tat process", "tat ollama", "sigkill"))) or any(
        p in norm
        for p in (
            "khong kill",
            "dung kill",
            "chua kill",
            "khong dung ",
            "dung dung ",
            "co nen kill",
            "co nen dung",
            "kill duoc khong",
            "dung duoc khong",
            "co nen tat",
        )
    )


def _resolve_member_candidates(raw_name: str, service: Any) -> list[str]:
    wanted = normalize_vi_text(raw_name.strip().rstrip(".!?,;:")).lstrip("@")
    if not wanted:
        return []
    members = list(service.list_members() or []) if (service is not None and hasattr(service, "list_members")) else []
    exact_uname = [str(m.get("username")) for m in members if m.get("username") and normalize_vi_text(str(m.get("username") or "")) == wanted]
    if len(exact_uname) == 1:
        return exact_uname
    by_full = [str(m.get("username")) for m in members if m.get("username") and normalize_vi_text(str(m.get("full_name") or m.get("fullName") or "")) == wanted]
    if by_full:
        return list(dict.fromkeys(by_full))
    partial: list[str] = []
    for m in members:
        uname = str(m.get("username") or "")
        if not uname:
            continue
        unorm = normalize_vi_text(uname)
        fnorm = normalize_vi_text(str(m.get("full_name") or m.get("fullName") or ""))
        if unorm.startswith(wanted) or wanted in unorm or wanted in fnorm.split():
            partial.append(uname)
    return list(dict.fromkeys(partial))


def _resolve_member_username(raw_name: str, service: Any) -> tuple[Optional[str], Optional[str]]:
    wanted = normalize_vi_text(raw_name.strip().rstrip(".!?,;:")).lstrip("@")
    if not wanted:
        return None, None
    members = list(service.list_members() or []) if (service is not None and hasattr(service, "list_members")) else []
    exact_uname = [m for m in members if normalize_vi_text(str(m.get("username") or "")) == wanted]
    if len(exact_uname) == 1:
        return str(exact_uname[0].get("username")), None
    by_full = [m for m in members if normalize_vi_text(str(m.get("full_name") or m.get("fullName") or "")) == wanted]
    if len(by_full) > 1:
        return None, "Có nhiều thành viên cùng tên; Sếp cung cấp username hoặc mã cụ thể ạ."
    if len(by_full) == 1:
        return str(by_full[0].get("username")), None
    return wanted, None


def _parse_ssh_resource_overrides(prefix: str, service: Any) -> dict[str, Any]:
    norm = normalize_vi_text(prefix)
    overrides: dict[str, Any] = {}
    if any(p in norm for p in ("khong cap gpu", "chi cap ssh", "khong kem gpu", "khong gpu", "gpu none")):
        overrides["grant_gpu"] = False
        overrides["gpu_mode"] = "NONE"
    elif any(p in norm for p in ("doc quyen", "exclusive", "full gpu")):
        overrides["grant_gpu"] = True
        overrides["gpu_mode"] = "EXCLUSIVE"
    elif any(p in norm for p in ("dung chung", "shared")):
        overrides["grant_gpu"] = True
        overrides["gpu_mode"] = "SHARED"

    cpu_m = re.search(r"\b(\d+)\s*(?:core|cores|vcpu|cpu)\b|\b(?:cpu|vcpu|core)\s*[:=]?\s*(\d+)\b", norm)
    if cpu_m:
        overrides["cpu_cores"] = int(cpu_m.group(1) or cpu_m.group(2))

    ram_m = re.search(r"\bram\s*[:=]?\s*(\d+)\s*gb\b|\b(\d+)\s*gb\s*ram\b", norm)
    if ram_m:
        overrides["ram_gb"] = int(ram_m.group(1) or ram_m.group(2))

    disk_m = re.search(r"\b(?:disk|storage|o cung|dung luong)\s*[:=]?\s*(\d+)\s*gb\b|\b(\d+)\s*gb\s*(?:disk|storage|o cung)\b", norm)
    if disk_m:
        overrides["storage_quota_gb"] = int(disk_m.group(1) or disk_m.group(2))

    vram_m = re.search(r"\b(?:vram|gpu)\s*[:=]?\s*(\d+)\s*gb\b", norm)
    if vram_m and overrides.get("gpu_mode") != "NONE":
        overrides["gpu_vram_gb"] = int(vram_m.group(1))
        overrides.setdefault("grant_gpu", True)

    dur_m = re.search(r"\b(\d+)\s*(?:ngay|days?)\b|\bthoi han\s*[:=]?\s*(\d+)\b", norm)
    if dur_m:
        overrides["duration_days"] = int(dur_m.group(1) or dur_m.group(2))

    known_hosts: set[str] = set()
    if service is not None and hasattr(service, "list_servers"):
        try:
            known_hosts = {str(s.get("id") or "").lower() for s in (service.list_servers() or []) if s.get("id")}
        except Exception:
            known_hosts = set()
    host_m = re.search(r"\b(?:tren|host|node|server|may chu)\s+([a-z0-9_-]+)\b", norm)
    if host_m:
        cand_h = host_m.group(1)
        if cand_h == "rack" and "track" in known_hosts:
            cand_h = "track"
        if cand_h in known_hosts or cand_h in {"workstation", "track"}:
            overrides["host_id"] = cand_h
    return overrides


def resolve_admin_turn(adapter: Any, request: Any, principal: Any, binding: Any, t0: float) -> Optional[TurnResult]:
    context = request.scoped_context
    text = context.get("raw_admin_input", request.text)
    op = ssh_decision_operation(text)
    norm = normalize_vi_text(text)
    pending = context.get("pending_admin_ssh_text")
    if not op and pending and (
        re.match(r"\s*(?:lý do|reason)\s*:", text, re.IGNORECASE)
        or re.match(r"\s*vì\s+\S", text, re.IGNORECASE)
    ):
        op = ssh_decision_operation(pending)
        target_text = pending
    else:
        target_text = text
    ambiguous_proc = ambiguous_process_decision(text)
    is_capability_question = bool(
        re.search(r"\b(?:kiem tra xem|da co the|co the\b.*\bchua|ho tro\b.*\bchua)\b", norm)
    )
    if is_capability_question:
        ambiguous_proc = False
    stop = (not ambiguous_proc) and (not is_capability_question) and (
        bool(
            re.match(
                r"^(?:(?:da |nho |hay |giup |sep |em |em oi |anh |chi |vui long )*)(?:"
                r"kill\b|sigkill\b|buoc dung\b|stop process\b|tat pid\b|"
                r"(?:dung|tat)\s+(?:(?:cac|nhung|hai|2|toan bo)\s+)?(?:ollama|python|bash|nodejs|node\.js|vllm|jupyter|tien trinh|process|pid)\b|"
                r"(?:dung|tat)\s+node\s+cua\b"
                r")",
                norm,
            )
        )
        or bool(re.search(r"\b(?:kill|sigkill)\s+(?:(?:cac|hai|2)\s+)?(?:pid|tien trinh|process|ollama|python|bash|nodejs|node\.js|\d{2,})\b", norm))
        or bool(re.search(r"\b(?:dung|tat)\s+(?:(?:cac|hai|2)\s+)?(?:tien trinh|process)\s+(?:thu|nay|do|vua|gpu|python|ollama|bash|node|nodejs|pid|cua)\b", norm))
        or bool(re.search(r"\b(?:dung|tat)\s+(?:ollama|python|bash|nodejs|node\.js|vllm|jupyter|pid\s*\d+)\b", norm))
    )
    ambiguous = ambiguous_ssh_decision(text) or ambiguous_proc
    if not op and not stop and not ambiguous:
        recent_turns = list(context.get("recent_turns") or [])
        last_asst = ""
        for rt in reversed(recent_turns):
            if str(rt.get("role") or "") == "assistant":
                last_asst = normalize_vi_text(str(rt.get("text") or ""))
                break
        asked_proc_clarify = any(
            marker in last_asst
            for marker in (
                "khong tim thay tien trinh",
                "chu tien trinh can dung",
                "neu ro @username",
                "neu ro host/pid",
                "thanh vien khop",
                "tien trinh gpu cua",
            )
        )
        stripped_reply = text.strip()
        if asked_proc_clarify and (
            re.fullmatch(r"@?[a-zA-Z][a-zA-Z0-9_.-]{1,40}", stripped_reply)
            or re.fullmatch(r"(?:pid\s*[:#]?\s*)?\d{2,}", stripped_reply, re.IGNORECASE)
        ):
            text = f"kill {stripped_reply}"
            target_text = text
            norm = normalize_vi_text(text)
            stop = True
        else:
            return None

    def finish(message: str, blocker: Optional[str] = None) -> TurnResult:
        return TurnResult(
            request_id=request.request_id, run_id=binding.run_id, status="OK", answer_draft=message,
            plan_candidates=list(binding.draft_candidates),
            goal_ledger=[{"goal_id": "g-admin", "requested_outcome": text,
                          "status": "PENDING_APPROVAL" if binding.draft_candidates else "BLOCKED",
                          "blocker": blocker, "next_action": "Xác nhận một lần trên Dashboard" if binding.draft_candidates else message}],
            tool_traces=[{"tool": e.get("tool"), "status": e.get("status"), "evidence_id": e.get("evidence_id")} for e in binding.tool_evidence],
            evidence_refs=[e["evidence_id"] for e in binding.tool_evidence if e.get("evidence_id")],
            duration_ms=int((time.monotonic() - t0) * 1000),
        )

    if ambiguous:
        return finish("Chưa lập phương án vì quyết định chưa rõ. Sếp nêu rõ duyệt, từ chối hoặc yêu cầu bổ sung khi muốn thực hiện ạ.", "UNCLEAR_ADMIN_DECISION")
    if not principal.is_admin:
        return finish("Thao tác này yêu cầu quyền Admin.", "ADMIN_ONLY")
    if request.mode == "read_only" or context.get("user_constraints", {}).get("read_only_turn"):
        return finish("Lượt này chỉ được kiểm tra; chưa lập phương án thay đổi.", "READ_ONLY_MODE")
    if time.monotonic() >= request.deadline_monotonic:
        raise TimeoutError("DEADLINE_EXCEEDED")

    if op:
        reason = extract_raw_admin_reason(text, context.get("last_admin_reason"))
        if op != "approve_ssh_request" and not (reason or "").strip():
            return finish("Dạ Sếp cung cấp lý do cho quyết định này ạ.", "MISSING_REASON")
        if len(reason or "") > 1000:
            return finish("Lý do vượt quá 1000 ký tự; Sếp vui lòng điều chỉnh trước khi xác nhận.", "REASON_TOO_LONG")
        mram = adapter.registry.service_context.get("mram_service")
        if mram is None:
            secure = getattr(adapter.registry, "secure_tools", None)
            if secure is not None and hasattr(secure, "_resolve_mram_service"):
                mram = secure._resolve_mram_service()
        if mram is not None and hasattr(mram, "list_requests_for_admin"):
            try:
                try:
                    requests = list(mram.list_requests_for_admin(status_filter="PENDING_APPROVAL,NEED_INFO", include_details=True))
                except TypeError:
                    requests = list(mram.list_requests_for_admin(status_filter="PENDING_APPROVAL,NEED_INFO"))
            except Exception:
                return finish("Chưa tra cứu được đầy đủ đơn SSH thực tế; chưa lập phương án.", "LOOKUP_UNAVAILABLE")
            from app.services.assistant_v5.mcp.evidence import build_tool_evidence_v51
            audit = build_tool_evidence_v51(tool="list_access_requests", source="mram_service",
                                            status="OK" if requests else "EMPTY", freshness="FRESH",
                                            data={"request_count": len(requests)}).to_contract_dict()
            if hasattr(binding, "record_tool_evidence"):
                binding.record_tool_evidence(audit)
            else:
                binding.tool_evidence.append(audit)
        else:
            ev = adapter.registry.call_tool("list_access_requests", {"count_only": False}, binding)
            if ev.get("status") not in {"OK", "EMPTY"}:
                return finish("Chưa tra cứu được đơn SSH thực tế; chưa lập phương án.", "LOOKUP_UNAVAILABLE")
            requests = (ev.get("data") or {}).get("requests") or []
        service = adapter.registry.service_context.get("labops_service")
        target = context.get("resolved_target") or {}
        focused = context.get("focused_entity") or {}
        exact_id = context.get("resolved_entity_id") if context.get("resolved_entity_type") == "SSH_REQUEST" else None
        if str(target.get("kind") or "").upper() == "SSH_REQUEST" and target.get("target_id"):
            exact_id = target.get("target_id")
        elif not exact_id and isinstance(focused, dict) and str(focused.get("kind") or "").upper() == "SSH_REQUEST" and focused.get("entity_id"):
            exact_id = focused.get("entity_id")
        elif not exact_id and str(context.get("last_query_domain") or "") == "ssh_requests":
            req_refs = [str(r) for r in ((context.get("canonical_entity_refs") or {}).get("requests") or []) if r]
            if len(req_refs) == 1 and any(p in normalize_vi_text(target_text) for p in ("don nay", "don vua xem", "ho so nay", "don do")):
                exact_id = req_refs[0]
        explicit = list(dict.fromkeys(re.findall(r"\b(?:sshreq-|sreq-|req-)[\w-]+\b", target_text, re.IGNORECASE)))
        cmd_scope = _decision_prefix(target_text)
        if op == "request_info_ssh_request":
            cmd_scope = re.split(r"\bbổ\s+sung\b", cmd_scope, maxsplit=1, flags=re.IGNORECASE)[0]
        cmd_scope_norm = normalize_vi_text(cmd_scope)
        plural_ssh_ref = any(
            p in cmd_scope_norm
            for p in ("hai don nay", "2 don nay", "hai don vua", "2 don vua", "ca hai don", "ca 2 don", "hai ban nay", "2 ban nay")
        )
        name = re.search(r"\bcủa\s+(.+?)\s*$", cmd_scope, re.IGNORECASE | re.DOTALL)
        matches = []
        if explicit:
            by_id = {str(r.get("id")): r for r in requests if r.get("id")}
            for req_id_tok in explicit:
                rec = by_id.get(req_id_tok)
                if rec is None:
                    detail_ev = adapter.registry.call_tool("get_access_status", {"target_id": str(req_id_tok)}, binding)
                    detail = (detail_ev.get("data") or {}).get("request") or {}
                    if detail_ev.get("status") == "OK" and str(detail.get("id")) == str(req_id_tok):
                        rec = detail
                if rec is None:
                    return finish(f"Chưa tìm thấy đơn SSH `{req_id_tok}` để xử lý; chưa lập phương án.", "REQUEST_NOT_FOUND")
                matches.append(rec)
        elif (
            str(target.get("resolution_type") or "").upper() == "GROUP"
            and target.get("group_targets")
            and all(str(gt.get("kind") or gt.get("entity_type") or "").upper() == "SSH_REQUEST" for gt in target.get("group_targets") or [])
        ) or (
            plural_ssh_ref
            and len([
                i for i in (context.get("last_presented_items") or [])
                if i.get("entity_type") == "SSH_REQUEST" and i.get("verified_delivered", True)
                and i.get("presentation_status", "SHOWN") in {"SHOWN", "CHUNKED"}
            ]) == 2
        ):
            grp_items = (
                list(target.get("group_targets") or [])
                if str(target.get("resolution_type") or "").upper() == "GROUP"
                else [
                    i for i in (context.get("last_presented_items") or [])
                    if i.get("entity_type") == "SSH_REQUEST" and i.get("verified_delivered", True)
                    and i.get("presentation_status", "SHOWN") in {"SHOWN", "CHUNKED"}
                ]
            )
            by_id = {str(r.get("id")): r for r in requests if r.get("id")}
            for gt in grp_items:
                gid = str(gt.get("entity_id") or gt.get("target_id") or "")
                rec = by_id.get(gid)
                if rec is not None:
                    matches.append(rec)
            if len(matches) != len(grp_items):
                return finish("Danh sách đơn SSH vừa hiển thị không còn khớp đầy đủ trên hệ thống; Sếp nêu rõ mã đơn giúp em ạ.", "AMBIGUOUS_REQUEST")
        elif name:
            # Explicit member names always override stale Working Context focus.
            exact_id = None
            raw_clause = re.split(
                r"(?::|;|—|\bnhưng\b|\bvới\b|\btrên\b|\bcấu\s+hình\b|\bkhông\s+cấp\b|\bchỉ\s+cấp\b|\bram\b|\bcpu\b|\bvcpu\b|\bcore\b|\bdisk\b|\bstorage\b|\bgpu\b|\d+\s*(?:core|gb|ngày)\b)",
                name.group(1),
                maxsplit=1,
                flags=re.IGNORECASE,
            )[0]
            member_tokens = [tok.strip() for tok in re.split(r"(?:\s+và\s+|\s*&\s*|\s*,\s*)", raw_clause) if tok.strip()]
            members = list(service.list_members() or []) if (service is not None and hasattr(service, "list_members")) else []
            seen_req_ids: set[str] = set()
            for mtok in member_tokens:
                wanted = normalize_vi_text(mtok.rstrip(".!?:;")).lstrip("@")
                member_matches = [m for m in members if wanted and normalize_vi_text(str(m.get("full_name") or m.get("fullName") or "")) == wanted]
                if len(member_matches) > 1:
                    return finish("Có nhiều thành viên cùng tên; Sếp cung cấp username hoặc mã đơn SSH cụ thể ạ.", "AMBIGUOUS_MEMBER")
                identities = {str(m.get(k)) for m in member_matches for k in ("id", "username") if m.get(k)}
                m_reqs = [
                    r for r in requests
                    if (identities and any(str(r.get(k)) in identities for k in ("username", "member_id")))
                    or (wanted and wanted in {normalize_vi_text(str(r.get(k) or "")).lstrip("@") for k in ("username", "full_name", "member_id")})
                ]
                if len(m_reqs) != 1:
                    return finish("Sếp cung cấp mã đơn SSH cụ thể để xác định đúng đơn ạ.", "AMBIGUOUS_REQUEST")
                rid = str(m_reqs[0].get("id") or "")
                if rid and rid not in seen_req_ids:
                    seen_req_ids.add(rid)
                    matches.append(m_reqs[0])
        elif exact_id:
            matches = [r for r in requests if str(r.get("id")) == str(exact_id)]
        else:
            member = context.get("resolved_member")
            wanted = normalize_vi_text(str(member or "")).lstrip("@")
            matches = [r for r in requests if wanted and wanted in {
                normalize_vi_text(str(r.get(k) or "")).lstrip("@") for k in ("username", "full_name", "member_id")
            }]
        if not matches and exact_id and not explicit:
            detail_ev = adapter.registry.call_tool("get_access_status", {"target_id": str(exact_id)}, binding)
            detail = (detail_ev.get("data") or {}).get("request") or {}
            if detail_ev.get("status") == "OK" and str(detail.get("id")) == str(exact_id):
                matches = [detail]
        if not matches or (not explicit and not plural_ssh_ref and len(matches) != 1 and not name):
            return finish("Sếp cung cấp mã đơn SSH cụ thể để xác định đúng đơn ạ.", "AMBIGUOUS_REQUEST")

        resource_overrides = _parse_ssh_resource_overrides(cmd_scope, service) if op == "approve_ssh_request" else {}
        steps = []
        summary_lines = []
        for idx, record in enumerate(matches):
            params: dict[str, Any] = {"reason": reason or ""}
            if record.get("version"):
                params["expected_version"] = int(record["version"])
            if op == "approve_ssh_request":
                rec = record.get("recommendation") or {}
                if rec.get("recommended_pool_id"):
                    params["config"] = {
                        "host_id": rec.get("recommended_host_id") or record.get("recommended_host"),
                        "pool_id": rec["recommended_pool_id"],
                        **{k: rec[k] for k in ("cpu_cores", "ram_gb", "storage_quota_gb", "gpu_mode", "gpu_uuid", "gpu_vram_gb", "duration_days") if k in rec},
                    }
                for ok, ov in resource_overrides.items():
                    params[ok] = ov
                    if "config" in params:
                        params["config"][ok] = ov
                if params.get("grant_gpu") is False or str(params.get("gpu_mode") or "").upper() == "NONE":
                    params.update({"grant_gpu": False, "gpu_mode": "NONE"})
                    if "config" in params:
                        params["config"].update({"gpu_mode": "NONE", "gpu_uuid": None, "gpu_vram_gb": None})
            steps.append(
                {
                    "step_id": "admin-ssh" if len(matches) == 1 else f"admin-ssh-{idx + 1}",
                    "operation": op,
                    "target_id": str(record["id"]),
                    "parameters": params,
                }
            )
            uname_lbl = record.get("username") or record.get("member_id") or ""
            line = f"- `{record['id']}` (@{uname_lbl})" if uname_lbl else f"- `{record['id']}`"
            if op == "approve_ssh_request" and resource_overrides:
                cfg_parts = [f"{k}={v}" for k, v in resource_overrides.items() if v is not None]
                if cfg_parts:
                    line += f" | cấu hình: {', '.join(cfg_parts)}"
            summary_lines.append(line)
        bundle_single = len(steps) > 1
        draft_reason = reason or ""
        verb_lbl = {"approve_ssh_request": "chấp nhận", "reject_ssh_request": "từ chối", "request_info_ssh_request": "yêu cầu bổ sung"}.get(op, op)
        draft_summary_text = (
            f"Đã lập phương án {verb_lbl} {len(steps)} đơn SSH:\n"
            + "\n".join(summary_lines)
            + (f"\nLý do (giữ nguyên văn): {reason}" if reason else "")
            + "\nSếp xác nhận một lần trên Dashboard để thực thi; hiện chưa thay đổi hệ thống."
        )
    else:
        service = adapter.registry.service_context.get("labops_service")
        if "labops_service" not in adapter.registry.service_context:
            secure = getattr(adapter.registry, "secure_tools", None)
            if secure is not None and hasattr(secure, "_get_runtime_services"):
                service = secure._get_runtime_services().get("labops_service")
        if service is None or not hasattr(service, "resolve_process_action_identity"):
            return finish("Chưa có nguồn xác minh tiến trình thực tế; chưa lập phương án dừng.", "PROCESS_LOOKUP_UNAVAILABLE")
        target = context.get("resolved_target") or {}
        if not target and any(p in norm for p in ("tien trinh nay", "tien trinh do", "tien trinh vua xem", "tien trinh vua roi", "process nay", "process do")):
            focus = context.get("focused_entity") or {}
            visible = [
                i for i in (context.get("last_presented_items") or [])
                if i.get("entity_type") in {"GPU_PROCESS", "PROCESS"} and i.get("verified_delivered")
                and i.get("presentation_status", "SHOWN") in {"SHOWN", "CHUNKED"}
            ]
            if str(focus.get("kind") or "").upper() in {"GPU_PROCESS", "PROCESS"} and focus.get("entity_id"):
                target = {**focus, "target_id": focus["entity_id"]}
            elif len(visible) == 1:
                target = {**visible[0], "target_id": visible[0]["entity_id"], "kind": visible[0]["entity_type"]}

        host = context.get("resolved_host") or target.get("host_id")
        named_host = re.search(r"\b(?:host|node|server)\s+([a-z0-9_-]+)\b", norm)
        if named_host:
            host = named_host.group(1)
        elif re.search(r"\b(workstation|rack|track)\b", norm):
            matched_h = re.search(r"\b(workstation|rack|track)\b", norm).group(1)
            pm_sid = str(getattr(getattr(service, "process_monitor", None), "server_id", "") or "").lower()
            host = "track" if (matched_h == "rack" and pm_sid == "track") else matched_h

        plural_proc_ref = any(
            p in norm
            for p in (
                "hai tien trinh nay", "2 tien trinh nay", "hai tien trinh do", "2 tien trinh do",
                "hai tien trinh vua", "2 tien trinh vua", "ca hai tien trinh", "ca 2 tien trinh",
                "hai process nay", "2 process nay",
            )
        )
        raw_pids = re.findall(r"\bpid\s*[:#]?\s*(\d+)\b", norm)
        if not raw_pids:
            raw_pids = re.findall(r"\b(?:kill|sigkill)\s+(?:-9\s+)?(\d{2,})\b", norm)
        explicit_pids = list(dict.fromkeys(int(p) for p in raw_pids))

        target_specs: list[dict[str, Any]] = []
        if (
            str(target.get("resolution_type") or "").upper() == "GROUP"
            and target.get("group_targets")
            and all(str(gt.get("kind") or gt.get("entity_type") or "").upper() in {"GPU_PROCESS", "PROCESS"} for gt in target.get("group_targets") or [])
        ) or plural_proc_ref:
            grp_items = (
                list(target.get("group_targets") or [])
                if str(target.get("resolution_type") or "").upper() == "GROUP"
                else [
                    i for i in (context.get("last_presented_items") or [])
                    if i.get("entity_type") in {"GPU_PROCESS", "PROCESS"} and i.get("verified_delivered", True)
                    and i.get("presentation_status", "SHOWN") in {"SHOWN", "CHUNKED"}
                ]
            )
            if len(grp_items) != 2:
                return finish("Chưa xác định được đúng hai tiến trình vừa liệt kê; Sếp nêu rõ host và PID cụ thể giúp em ạ.", "AMBIGUOUS_PROCESS")
            for gt in grp_items:
                raw_ref = str(gt.get("target_id") or gt.get("entity_id") or "")
                target_specs.append({
                    "ref": raw_ref if len(raw_ref.split(":")) == 4 else "",
                    "host_id": host or gt.get("host_id"),
                    "pid": gt.get("pid"),
                })
        elif len(explicit_pids) >= 1:
            for ep in explicit_pids:
                target_specs.append({"ref": "", "host_id": host, "pid": ep})
        elif target.get("pid") or str(target.get("kind") or "").upper() in {"GPU_PROCESS", "PROCESS"}:
            raw_ref = str(target.get("target_id") or target.get("entity_id") or "")
            target_specs.append({
                "ref": raw_ref if len(raw_ref.split(":")) == 4 else "",
                "host_id": host,
                "pid": target.get("pid"),
            })
        else:
            # Resolve natural-language process query by owner + software and/or GPU usage (never limited to Ollama)
            owner_match = re.search(r"\bcủa\s+(?:thành viên\s+|bạn\s+|user\s+)?@?([\w .'-]+?)(?:\s+(?:trên|host|node|server)\b|[.!?]*$)", text, re.IGNORECASE)
            raw_owner = owner_match.group(1) if owner_match else (context.get("resolved_member") or "")
            if not raw_owner:
                short_owner_match = re.match(
                    r"^(?:(?:dạ|nhờ|hãy|giúp|sếp|em|em ơi|anh|chị|vui lòng)\s+)*(?:kill|sigkill|buộc dừng|dừng|tắt)\s+(?:-9\s+)?@?([a-zA-Z0-9_.-]+)(?:\s+(?:trên|host|node|server)\b|[.!?]*$)",
                    text.strip(),
                    re.IGNORECASE,
                )
                if short_owner_match:
                    cand_owner = short_owner_match.group(1)
                    if normalize_vi_text(cand_owner) not in {
                        "pid", "tien", "process", "gpu", "ollama", "python", "bash", "node", "nodejs",
                        "vllm", "jupyter", "cac", "nhung", "hai", "2", "toan", "tat", "dung",
                    }:
                        raw_owner = cand_owner
            raw_owner_str = str(raw_owner or "").strip()
            wanted_norm = normalize_vi_text(raw_owner_str.rstrip(".!?,;:")).lstrip("@")
            if not wanted_norm:
                return finish("Sếp cung cấp host/PID hoặc username chủ tiến trình cần dừng ạ.", "MISSING_OWNER")

            sw_known = ("ollama", "python", "bash", "node", "vllm", "jupyter", "uvicorn")
            sw_hit = next((sw for sw in sw_known if re.search(rf"\b{sw}\b", norm)), None)
            if not sw_hit:
                sw_m = re.search(r"\btien trinh\s+([a-z0-9_.-]+)\s+cua\b", norm)
                if sw_m and sw_m.group(1) not in {"gpu", "nao", "nay", "do", "thu", "hai", "cac"}:
                    sw_hit = sw_m.group(1)
            explicit_gpu = bool(re.search(r"\btien trinh\s+gpu\b|\bprocess\s+gpu\b|\bcac\s+tien trinh\b.*\bgpu\b", norm))
            wants_gpu = explicit_gpu or (not sw_hit)
            is_plural_query = any(
                k in norm
                for k in (
                    "cac tien trinh", "nhung tien trinh", "toan bo tien trinh",
                    "cac process", "all process", "toan bo gpu", "tat ca gpu",
                )
            )

            def _filter_rows_for_owner(all_rows: list[dict[str, Any]], uname: str) -> list[dict[str, Any]]:
                out: list[dict[str, Any]] = []
                for r in all_rows:
                    row_owner = str(r.get("username") or r.get("owner") or "")
                    if row_owner != uname:
                        continue
                    cmd_text = str(r.get("command") or r.get("cmdline") or r.get("command_line") or r.get("name") or r.get("process_name") or "").lower()
                    if sw_hit and sw_hit not in cmd_text:
                        continue
                    if wants_gpu:
                        uses_gpu = (
                            r.get("gpu_index") is not None
                            or int(r.get("gpu_vram_mb") or r.get("vram_mb") or 0) > 0
                            or bool(r.get("gpu_uuid"))
                            or bool(r.get("uses_gpu"))
                            or str(r.get("workload_kind") or "").upper() in {"TRAINING", "INFERENCE", "GPU"}
                        )
                        if not uses_gpu:
                            continue
                    out.append(r)
                return out

            candidates = _resolve_member_candidates(raw_owner_str, service)
            if len(candidates) == 1:
                owner_name = candidates[0]
                rows = list(service.list_processes(server_id=host, username=owner_name, search=sw_hit) or [])
                matched_rows = _filter_rows_for_owner(rows, owner_name)
            elif len(candidates) > 1:
                all_rows = list(service.list_processes(server_id=host, search=sw_hit) or [])
                active_cands = []
                for cand_u in candidates:
                    c_rows = _filter_rows_for_owner(all_rows, cand_u)
                    if c_rows:
                        active_cands.append((cand_u, c_rows))
                if len(active_cands) == 1:
                    owner_name, matched_rows = active_cands[0]
                elif len(active_cands) > 1:
                    opts = ", ".join(f"@{u}" for u, _ in active_cands[:6])
                    return finish(
                        f"Có {len(active_cands)} thành viên khớp `{raw_owner_str}` đang chạy tiến trình phù hợp ({opts}). Sếp nêu rõ `@username` cụ thể giúp em ạ.",
                        "AMBIGUOUS_MEMBER",
                    )
                else:
                    if wants_gpu:
                        return finish(f"Không tìm thấy tiến trình GPU nào của thành viên khớp `{raw_owner_str}` đang chạy để dừng.", "PROCESS_NOT_FOUND")
                    return finish(f"Không tìm thấy tiến trình phù hợp của thành viên khớp `{raw_owner_str}` đang chạy để dừng.", "PROCESS_NOT_FOUND")
            else:
                owner_name = wanted_norm
                rows = list(service.list_processes(server_id=host, username=owner_name, search=sw_hit) or [])
                matched_rows = _filter_rows_for_owner(rows, owner_name)

            if not matched_rows:
                if wants_gpu:
                    return finish(f"Không tìm thấy tiến trình GPU nào của `{owner_name}` đang chạy để dừng.", "PROCESS_NOT_FOUND")
                return finish(f"Không tìm thấy tiến trình phù hợp của `{owner_name}` đang chạy để dừng.", "PROCESS_NOT_FOUND")
            if len(matched_rows) > 1 and not is_plural_query:
                def _fmt_cand(r: dict[str, Any]) -> str:
                    h = r.get("host_id") or r.get("server_id") or host or "host"
                    vram_mb = int(r.get("gpu_vram_mb") or r.get("vram_mb") or 0)
                    raw_cmd = str(
                        r.get("command") or r.get("cmdline") or r.get("command_line")
                        or r.get("name") or r.get("process_name") or ""
                    ).strip()
                    short_cmd = (raw_cmd[:33] + "...") if len(raw_cmd) > 36 else raw_cmd
                    parts = [str(h)]
                    if vram_mb > 0:
                        parts.append(f"{vram_mb / 1024:.1f} GiB" if vram_mb >= 512 else f"{vram_mb} MiB")
                    if short_cmd:
                        parts.append(short_cmd)
                    return f"PID {r.get('pid')} ({', '.join(parts)})"

                cands = ", ".join(_fmt_cand(r) for r in matched_rows[:6])
                if wants_gpu:
                    return finish(
                        f"Tìm thấy {len(matched_rows)} tiến trình GPU của `{owner_name}` ({cands}). Sếp nêu rõ host/PID cụ thể hoặc yêu cầu `kill các tiến trình gpu của {owner_name}` giúp em ạ.",
                        "AMBIGUOUS_PROCESS",
                    )
                return finish(
                    f"Tìm thấy {len(matched_rows)} tiến trình của `{owner_name}` ({cands}). Sếp nêu rõ host/PID cụ thể hoặc yêu cầu dừng `các tiến trình ...` giúp em ạ.",
                    "AMBIGUOUS_PROCESS",
                )
            for r in matched_rows:
                target_specs.append({
                    "ref": str(r.get("ref") or ""),
                    "host_id": host or r.get("host_id") or r.get("server_id"),
                    "pid": r.get("pid"),
                    "vram_mb": int(r.get("gpu_vram_mb") or r.get("vram_mb") or 0),
                    "resolved_username": owner_name,
                })

        if not target_specs:
            return finish("Sếp cung cấp host/PID hoặc chọn đúng tiến trình đã liệt kê ạ.", "MISSING_PROCESS")

        members_by_uname: dict[str, dict[str, Any]] = {}
        if hasattr(service, "list_members"):
            try:
                members_by_uname = {
                    str(m.get("username")): m
                    for m in (service.list_members() or [])
                    if m.get("username")
                }
            except Exception:
                members_by_uname = {}

        explicit_sigkill = any(p in norm for p in ("sigkill", "kill -9", "buoc dung", "cuong che"))
        steps = []
        proc_lines = []
        seen_targets: set[str] = set()
        for idx, spec in enumerate(target_specs):
            try:
                cand_ref = str(spec.get("ref") or "")
                identity = service.resolve_process_action_identity(
                    ref=cand_ref if len(cand_ref.split(":")) == 4 else "",
                    host_id=spec.get("host_id"),
                    pid=spec.get("pid"),
                )
            except Exception as exc:
                # Source errors are data, never executable instructions.
                from app.services.assistant_v5.mcp.evidence import scrub_secret_text
                return finish("Chưa thể xác minh tiến trình: " + scrub_secret_text(str(exc))[:240], "PROCESS_LOOKUP_FAILED")
            required = ("target_id", "host_id", "pid", "expected_start_ticks", "expected_boot_id", "expected_uid", "owner", "command")
            if any(identity.get(k) is None or identity.get(k) == "" for k in required):
                return finish("Thiếu định danh tiến trình đầy đủ; chưa lập phương án dừng.", "INCOMPLETE_PROCESS_IDENTITY")
            tid = str(identity["target_id"])
            if tid in seen_targets:
                continue
            seen_targets.add(tid)
            params = {k: v for k, v in identity.items() if k != "target_id"}
            if explicit_sigkill:
                params.update({"force_confirmed": True, "kill_tree": False, "reason": text})
                proc_op = "kill_process"
                sig_lbl = "SIGKILL"
            else:
                params.update({"terminate_tree": False, "reason": text})
                proc_op = "stop_process"
                sig_lbl = "SIGTERM"
            steps.append(
                {
                    "step_id": "admin-process" if len(target_specs) == 1 else f"admin-process-{idx + 1}",
                    "operation": proc_op,
                    "target_id": tid,
                    "parameters": params,
                }
            )
            resolved_uname = str(spec.get("resolved_username") or "")
            if not resolved_uname and hasattr(service, "resolve_process_owner"):
                try:
                    cand_u = service.resolve_process_owner(
                        uid=identity.get("expected_uid"),
                        fallback_user=identity.get("owner"),
                        container_id=identity.get("expected_container_id"),
                    )
                    if cand_u and (not members_by_uname or cand_u in members_by_uname):
                        resolved_uname = str(cand_u)
                except Exception:
                    resolved_uname = ""
            mem_rec = members_by_uname.get(resolved_uname) or {}
            full_name = str(mem_rec.get("full_name") or mem_rec.get("fullName") or "").strip()
            if resolved_uname and full_name:
                owner_lbl = f"`@{resolved_uname}` ({full_name}, UID `{identity['owner']}`)"
            elif resolved_uname:
                owner_lbl = f"`@{resolved_uname}` (UID `{identity['owner']}`)"
            else:
                owner_lbl = f"owner `{identity['owner']}`"
            vram_mb = int(spec.get("vram_mb") or 0)
            vram_lbl = (
                f" | GPU `{vram_mb / 1024:.1f} GiB`"
                if vram_mb >= 512
                else (f" | GPU `{vram_mb} MiB`" if vram_mb > 0 else "")
            )
            proc_lines.append(
                f"- `{identity['host_id']}` | {owner_lbl} | PID `{identity['pid']}`{vram_lbl} | "
                f"`{sig_lbl}` | `{str(identity['command'])[:120]}`"
            )
        bundle_single = len(steps) > 1
        draft_reason = text[:1000]
        can_confirm_in_zalo = all(st.get("operation") == "stop_process" for st in steps)
        confirm_hint = (
            "\nSếp trả lời `XÁC NHẬN` / `ĐỒNG Ý` ngay tại đây (hoặc duyệt trên Dashboard) để thực thi; hiện chưa thay đổi hệ thống."
            if can_confirm_in_zalo
            else "\nSếp xác nhận một lần trên Dashboard để thực thi; hiện chưa thay đổi hệ thống."
        )
        draft_summary_text = (
            f"Đã lập phương án dừng {len(steps)} tiến trình (giữ nguyên phạm vi mục tiêu, không tự mở rộng):\n"
            + "\n".join(proc_lines)
            + confirm_hint
        )

    if time.monotonic() >= request.deadline_monotonic:
        raise TimeoutError("DEADLINE_EXCEEDED")
    ev = adapter.registry.call_tool(
        "draft_action_candidate",
        {"steps": steps, "reason": draft_reason, "bundle_single_approval": bundle_single},
        binding,
    )
    if ev.get("status") != "OK":
        return finish(str((ev.get("data") or {}).get("message") or "Chưa lập được phương án; chưa thực thi thao tác nào."), ev.get("error_code") or "DRAFT_BLOCKED")
    return finish(draft_summary_text)
