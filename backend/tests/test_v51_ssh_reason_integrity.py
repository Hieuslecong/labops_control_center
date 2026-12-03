"""SSH administrative text is immutable business data, not generated prose."""
import pytest
from app.services.mram_service import normalize_ssh_decision_reason, MramValidationError
from app.services.assistant_v4.admin_action_catalog import validate_action_args, render_v5_confirmation_prompt

@pytest.mark.parametrize('size', [250, 300, 1000])
def test_exact_reason_boundaries(size):
    reason = ' \n' + 'Đ' * (size - 4) + '\n '
    assert normalize_ssh_decision_reason(decision='REJECTED', reason=reason) == reason
    assert validate_action_args('reject_ssh_request', {'target_id': 'req-test', 'reason': reason})['reason'] == reason

@pytest.mark.parametrize('reason', ['', 'Đã kiểm tra hồ sơ, GVHD và tài nguyên hợp lệ', 'x' * 1001])
def test_invalid_reject_reason(reason):
    with pytest.raises((MramValidationError, ValueError)):
        validate_action_args('reject_ssh_request', {'target_id': 'req-test', 'reason': reason})

@pytest.mark.parametrize('payload', [
    {'reason': 'Lý do khác', 'note': 'Lý do gốc'},
    {'reason': 'Lý do khác', 'parameters': {'note': 'Lý do gốc'}},
    {'parameters': {'reason': 'Lý do khác', 'note': 'Lý do gốc'}},
])
def test_conflicts_at_every_scope(payload):
    from app.services.mram_service import normalize_ssh_reason_payload
    with pytest.raises(MramValidationError, match='reason|note'):
        normalize_ssh_reason_payload(decision='REJECTED', payload=payload)

@pytest.mark.parametrize('payload', [
    {'note': '  Dùng Colab.\n\nXin bổ sung GVHD! @sv  '},
    {'parameters': {'note': '  Dùng Colab.\n\nXin bổ sung GVHD! @sv  '}},
    {'parameters': {'reason': '  Dùng Colab.\n\nXin bổ sung GVHD! @sv  '}},
])
def test_confirmation_uses_canonical_payload(payload):
    expected = '  Dùng Colab.\n\nXin bổ sung GVHD! @sv  '
    prompt = render_v5_confirmation_prompt(action_type='reject_ssh_request', target_type='SSH_REQUEST', target_id='req-test', confirmation_mode='DASHBOARD_STEP_UP', preview=payload)
    assert expected in prompt


def test_alias_whitespace_conflict_is_not_silently_ignored():
    with pytest.raises(MramValidationError):
        normalize_ssh_decision_reason(decision='REJECTED', reason=' Lý do gốc ', note='Lý do gốc')


def test_confirmation_preserves_literal_admin_text():
    reason = 'Chỉ cấp SSH.\n\nVí dụ ghi chú: token=administrative-example; otp: ABC123.'
    prompt = render_v5_confirmation_prompt(action_type='reject_ssh_request', target_type='SSH_REQUEST', target_id='req-test', confirmation_mode='DASHBOARD_STEP_UP', reason=reason)
    assert reason in prompt

@pytest.mark.parametrize('scope', ['reason', 'note', 'parameters'])
def test_rest_alias_canonicalizes_once(scope, monkeypatch):
    import asyncio
    from types import SimpleNamespace
    from app.api.v1.endpoints import mram as ep
    reason = '  Thiếu GVHD!\n\nDùng Colab; giữ dấu @ #.  '
    seen = []
    monkeypatch.setattr(ep, '_authorize_admin_decision', lambda *a, **k: None)
    monkeypatch.setattr(ep, 'mram_service', SimpleNamespace(decide_ssh_request=lambda **kw: seen.append(kw) or kw))
    payload = {scope: {'note': reason} if scope == 'parameters' else reason}
    asyncio.run(ep.admin_reject_ssh_request('req-test', payload, p=SimpleNamespace(username='admin'), step_up_token=None))
    assert seen[0]['reason'] == reason
    assert 'note' not in seen[0]


def test_immutable_plan_binds_exact_reason_and_rejects_conflicts(tmp_path):
    from test_zeroclaw_v5_1_plans_approval_and_execution import _build_env
    from app.services.assistant_v5.plan_and_execution import PlanValidatorV51
    svc, facade, core, admin = _build_env(tmp_path)
    validator = PlanValidatorV51(svc.db, service_context=facade.approvals.service_context)
    reason = 'Chỉ dùng Colab.\n\nGhi chú token=literal-text; giữ nguyên.  '
    result = validator.create_immutable_plan(principal=admin, request_id='input', raw_steps=[{'operation': 'reject_ssh_request', 'target_id': 'req-101', 'parameters': {'note': reason}}], impact_summary='Từ chối SSH', dry_run=True)
    assert result['status'] == 'VALID_DRY_RUN', result
    assert result['plan']['steps'][0]['parameters']['reason'] == reason
    bad = validator.create_immutable_plan(principal=admin, request_id='input', raw_steps=[{'operation': 'reject_ssh_request', 'target_id': 'req-101', 'reason': 'Lý do khác', 'parameters': {'note': reason}}], impact_summary='Từ chối SSH', dry_run=True)
    assert bad['status'] == 'ERROR'

@pytest.mark.parametrize('decision', ['REJECTED', 'NEED_INFO'])
def test_input_confirmation_db_and_notification_are_identical(tmp_path, monkeypatch, decision):
    from datetime import datetime, timedelta, timezone
    from app.db.models import ServerAccessRequestRecord, RequestApprovalRecord
    from app.services.mram_service import MramService, labops_service
    from sqlalchemy import select
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service
    svc, _, _ = _build_parity_service(tmp_path)
    now = datetime.now(timezone.utc)
    reason = '  Cần xác nhận GVHD.\n\nDùng Colab; @sinhvien #test! ' + 'Đ' * 500 + '\n '
    with svc.db.session_scope() as session:
        session.add(ServerAccessRequestRecord(id='req-exact', request_type='INITIAL', member_id='mem-khuongnd', username='khuongnd', member_category='STUDENT', project_title='Isolated', status='PENDING_APPROVAL', version=1, submitted_at=now, review_expires_at=now + timedelta(hours=24), created_at=now, updated_at=now))
    mram = MramService(str(tmp_path), db_manager=svc.db)
    monkeypatch.setattr(labops_service, '_save_persistent_data', lambda: None)
    observed = []
    def notify(**kwargs):
        with svc.db.session_scope() as session:
            req = session.get(ServerAccessRequestRecord, 'req-exact')
            assert req.status == decision
            assert req.decision_reason == reason  # notification only after commit
        observed.append(kwargs['reason'])
        return {'delivery_status': 'TEST_CAPTURE'}
    monkeypatch.setattr(mram, '_notify_applicant_decision', notify)
    action = 'reject_ssh_request' if decision == 'REJECTED' else 'request_info_ssh_request'
    prompt = render_v5_confirmation_prompt(action_type=action, target_type='SSH_REQUEST', target_id='req-exact', confirmation_mode='DASHBOARD_STEP_UP', preview={'parameters': {'note': reason}})
    assert reason in prompt
    mram.decide_ssh_request(request_id='req-exact', decision=decision, approver_username='admin', note=reason)
    assert observed == [reason]
    with svc.db.session_scope() as session:
        assert session.execute(select(RequestApprovalRecord).where(RequestApprovalRecord.request_id == 'req-exact')).scalar_one().reason == reason
    with pytest.raises(Exception, match='lặp lại|state|trạng thái|stale version'):
        # NEED_INFO is reviewable again only with the new version.
        mram.decide_ssh_request(request_id='req-exact', decision=decision, approver_username='admin', reason=reason, expected_version=1)
    assert observed == [reason]


def test_v5_dashboard_cannot_execute_tampered_reason(tmp_path):
    from datetime import datetime, timedelta, timezone
    from app.db.models import ServerAccessRequestRecord, V4ActionProposalRecord
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service
    svc, _, _ = _build_parity_service(tmp_path)
    now = datetime.now(timezone.utc)
    with svc.db.session_scope() as session:
        session.add(ServerAccessRequestRecord(id='req-frozen', member_id='mem-khuongnd', username='khuongnd', status='PENDING_APPROVAL', version=1, review_expires_at=now + timedelta(hours=24)))
    approvals = svc.v4.approvals
    unit = approvals.commit_v5_approval_unit(requester_id='admin', requester_role='ADMIN', approver_chat_id='zalo-adm', origin_chat_id='zalo-adm', session_id='session-test', unit_kind='MUTATION', action_type='reject_ssh_request', target_type='SSH_REQUEST', target_id='req-frozen', canonical_args={'note': 'Lý do gốc nguyên văn'}, mark_presented_immediately=True)
    with svc.db.session_scope() as session:
        row = session.get(V4ActionProposalRecord, unit['action_id'])
        row.canonical_args_json = {**row.canonical_args_json, 'reason': 'Lý do đã đổi'}
    with pytest.raises(PermissionError, match='TAMPERED'):
        approvals.approve_v5_dashboard_unit(action_id=unit['action_id'], actor_username='admin', actor_role='ADMIN', step_up_ok=True)


def test_request_info_retry_without_version_does_not_duplicate(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.db.models import ServerAccessRequestRecord
    from app.services.mram_service import MramService, MramConflictError, labops_service
    from test_zalo_admin_parity_and_disambiguation import _build_parity_service
    svc, _, _ = _build_parity_service(tmp_path)
    with svc.db.session_scope() as session:
        session.add(ServerAccessRequestRecord(id='req-retry', member_id='mem-khuongnd', username='khuongnd', status='NEED_INFO', version=2, decision_reason='Bổ sung xác nhận GVHD', review_expires_at=datetime.now(timezone.utc) + timedelta(hours=24)))
    mram = MramService(str(tmp_path), db_manager=svc.db)
    sent = []
    monkeypatch.setattr(mram, '_notify_applicant_decision', lambda **kw: sent.append(kw) or {})
    monkeypatch.setattr(labops_service, '_save_persistent_data', lambda: None)
    with pytest.raises(MramConflictError, match='lặp lại'):
        mram.decide_ssh_request(request_id='req-retry', decision='NEED_INFO', reason='Bổ sung xác nhận GVHD', approver_username='admin')
    assert not sent

@pytest.mark.parametrize('candidate', [
    {'operation': 'reject_ssh_request', 'target_id': 'req-test', 'note': 'Nội dung nguyên văn'},
    {'steps': [{'operation': 'reject_ssh_request', 'target_id': 'req-test', 'note': 'Nội dung nguyên văn'}]},
])
def test_candidate_note_envelope_alias(candidate, tmp_path):
    from types import SimpleNamespace
    from app.services.assistant_v5.mcp.capabilities import MCPCapabilityRegistry, _DraftCandidateIn
    parsed = _DraftCandidateIn.model_validate(candidate)
    registry = object.__new__(MCPCapabilityRegistry)
    registry.service_context = {}
    result = registry._validate_candidate_impl(parsed, SimpleNamespace(user_constraints={}))
    assert result["valid"], result
    assert result["steps"][0]["parameters"]["reason"] == "Nội dung nguyên văn"
    assert "note" not in result["steps"][0]["parameters"]
