"""Durable decision notifications preserve administrator text without formatter rewriting."""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.db.models import ServerAccessRequestRecord, V4NotificationOutboxRecord
from app.db.session import DatabaseManager
from app.services.assistant_v4.event_store import EventEnvelope, EventStoreService
from app.services.assistant_v4.inbox_outbox import OutboxV4Service, chunk_zalo_message
from app.services.assistant_v4.notification_policy import EventPolicyEngine


def _restore(parts):
    return ''.join(re.sub(r'^\[Phần \d+/\d+\]\n', '', part) for part in parts)


@pytest.mark.parametrize('size', [250, 300, 1000, 2800])
def test_chunks_preserve_every_character(size):
    text = ('  Lý do: **giữ nguyên**; a_b | [ghi chú].\n\n  Xác nhận GVHD!\t\n' * 70)[:size] + ' \n'
    parts = chunk_zalo_message(text, max_chars=250)
    assert all(len(part) <= 250 for part in parts)
    assert _restore(parts) == text


@pytest.mark.parametrize('event_type,decision', [('request.rejected', 'REJECTED'), ('request.approved', 'APPROVED'), ('request.updated', 'NEED_INFO')])
def test_policy_uses_committed_verbatim_reason_and_deduplicates(tmp_path, event_type, decision):
    db = DatabaseManager(str(tmp_path))
    reason = ('  **Xác nhận**: token=abcdefghi; giữ_dấu | [GVHD].\n\n  Đoạn thứ hai!\t\n' * 30)[:1000]
    now = datetime.now(timezone.utc)
    with db.session_scope() as session:
        session.add(ServerAccessRequestRecord(id='ssh-test', member_id='member-test', username='student', status=decision, version=2, decision_reason=reason, decided_at=now, review_expires_at=now + timedelta(hours=24)))
    events = EventStoreService(db)
    events.emit(EventEnvelope(source='labops-core', source_event_id='decision:test:2', event_type=event_type, resource_id='ssh-test', source_version=2, payload={'request_id': 'ssh-test', 'username': 'student', 'decision': decision, 'reason': reason}))
    policy = EventPolicyEngine(db)
    policy._verified_user_recipient = lambda *a, **kw: 'student-chat'
    policy._verified_supervisor_recipient = lambda *a, **kw: None
    policy._verified_admins = lambda *a, **kw: []
    policy.outbox.target_chars = 250
    policy.process_events()
    policy.process_events()
    with db.session_scope() as session:
        rows = session.execute(select(V4NotificationOutboxRecord).order_by(V4NotificationOutboxRecord.chunk_index)).scalars().all()
        assert rows
        assert reason in _restore([row.body_text for row in rows])
        assert len({row.dedupe_key for row in rows}) == len(rows)


def test_next_chunk_waits_for_previous_delivery(tmp_path):
    db = DatabaseManager(str(tmp_path))
    outbox = OutboxV4Service(db, target_chars=250)
    outbox.enqueue(dedupe_key='decision:test', recipient_id='student', event_type='request.rejected', body_text='Nội dung. ' * 100)
    first = outbox.claim_batch('worker-1', batch_size=100)
    assert len(first) == 1
    assert outbox.claim_batch('worker-2', batch_size=100) == []


@pytest.mark.parametrize('decision', ['APPROVED', 'REJECTED', 'NEED_INFO'])
@pytest.mark.parametrize('v4_enabled,event_present', [(False, False), (True, False), (True, True)])
def test_direct_notifications_queue_only_committed_reason_and_retry_dedup(tmp_path, monkeypatch, decision, v4_enabled, event_present):
    import sys
    from app.db.models import NotificationOutboxRecord, ZaloIdentityLinkRecord
    from app.services.mram_service import MramService
    from app.services.zalo_assistant.notification_dispatcher import NotificationDispatcher
    from app.services.zalo_assistant.quota_ledger import QuotaLedger
    db = DatabaseManager(str(tmp_path))
    now = datetime.now(timezone.utc)
    reason = ('  **Xác nhận**: token=abcdefghi; giữ_dấu | [GVHD].\n\n  Đoạn thứ hai!\t\n' * 30)[:1000]
    with db.session_scope() as session:
        session.add(ServerAccessRequestRecord(id='ssh-test', member_id='member-test', username='student', status=decision, version=2, decision_reason=reason, decided_at=now, review_expires_at=now + timedelta(hours=24)))
        session.add(ZaloIdentityLinkRecord(id='link-test', zalo_user_id='student-chat', username='student', member_id='member-test', role='RESEARCHER', status='ACTIVE', verified_at=now))
    if event_present:
        EventStoreService(db).emit(EventEnvelope(
            source='labops-core', source_event_id=f'request:ssh-test:v2:{decision.lower()}',
            event_type={'APPROVED': 'request.approved', 'REJECTED': 'request.rejected', 'NEED_INFO': 'request.updated'}[decision],
            resource_id='ssh-test', source_version=2,
            payload={'request_id': 'ssh-test', 'username': 'student', 'decision': decision, 'reason': reason},
        ))
    dispatcher = NotificationDispatcher(str(tmp_path), db_manager=db, quota_ledger=QuotaLedger(str(tmp_path)))
    fake_service = SimpleNamespace(v4=SimpleNamespace(config=SimpleNamespace(enabled=v4_enabled, shadow_mode=False, notification_v2=True)), notification_dispatcher=dispatcher)
    monkeypatch.setitem(sys.modules, 'app.services.zalo_assistant.service', SimpleNamespace(zalo_assistant_service=fake_service))
    monkeypatch.setenv('MRAM_IMMEDIATE_ZALO_SEND', '1')
    service = MramService(str(tmp_path), db_manager=db)
    kwargs = dict(request_id='ssh-test', decision=decision, reason=reason, approver_username='admin', approved_config={}, provisioning=None)
    assert service._notify_applicant_decision(**{**kwargs, 'reason': 'uncommitted replacement'})['delivery_status'] == 'DECISION_NOT_COMMITTED'
    result = service._notify_applicant_decision(**kwargs)
    assert result['delivery_status'] == ('DELEGATED_TO_V4_POLICY' if event_present else 'QUEUED_FOR_APPLICANT')
    assert reason in result['message_preview']
    service._notify_applicant_decision(**kwargs)
    with db.session_scope() as session:
        rows = session.execute(select(NotificationOutboxRecord).order_by(NotificationOutboxRecord.created_at)).scalars().all()
        if event_present:
            assert rows == []
            return
        assert reason in _restore([row.message_text for row in rows])
        assert len(rows) == len({row.idempotency_key for row in rows})
        assert all(row.status == 'PENDING' for row in rows)


@pytest.mark.parametrize('transport_error', [TimeoutError, ConnectionResetError])
def test_legacy_partial_delivery_retry_never_replays_accepted_chunk(tmp_path, transport_error):
    from app.db.models import NotificationOutboxRecord
    from app.services.zalo_assistant.notification_dispatcher import NotificationDispatcher
    from app.services.zalo_assistant.quota_ledger import QuotaLedger
    db = DatabaseManager(str(tmp_path))
    dispatcher = NotificationDispatcher(str(tmp_path), db_manager=db, quota_ledger=QuotaLedger(str(tmp_path)))
    for idx in range(1, 4):
        dispatcher.enqueue(idempotency_key=f'decision:part{idx}of3', recipient_id='student', event_type='MRAM_SSH_REQUEST_REJECTED', message_text=f'part-{idx}')
    sent = []
    async def send(recipient, text):
        sent.append(text)
        if text == 'part-2':
            raise transport_error('response lost after provider acceptance')
        return text
    asyncio.run(dispatcher.dispatch_pending(send))
    asyncio.run(dispatcher.dispatch_pending(send))
    assert sent == ['part-1', 'part-2']
    with db.session_scope() as session:
        rows = session.execute(select(NotificationOutboxRecord).order_by(NotificationOutboxRecord.created_at)).scalars().all()
        assert [row.status for row in rows] == ['SENT', 'DELIVERY_UNKNOWN', 'PENDING']


def test_notification_worker_bypasses_plain_text_formatter(monkeypatch):
    import app.services.zalo_assistant.worker as worker_module
    text = '  **Giữ nguyên** | a_b; [GVHD]\n\n  đoạn 2!\t\n'
    delivered = []
    async def send_message(**kwargs):
        delivered.append(kwargs['text'])
        return SimpleNamespace(message_id='fake-1')
    async def dispatch(send_fn, **kwargs):
        await send_fn('student', text)
    worker = worker_module.ZaloPollingWorker.__new__(worker_module.ZaloPollingWorker)
    worker.identity_rbac = SimpleNamespace(list_subscriptions=lambda: [])
    worker.dispatcher = SimpleNamespace(dispatch_pending=dispatch)
    monkeypatch.setattr(worker_module, 'format_zalo_plain_text', lambda *a, **kw: pytest.fail('formatter must not alter notification'))
    asyncio.run(worker._flush_notification_outbox(SimpleNamespace(send_message=send_message)))
    assert delivered == [text]


@pytest.mark.parametrize('transport_error', [TimeoutError, ConnectionResetError])
def test_v4_partial_delivery_does_not_replay_or_overtake_unknown_chunk(tmp_path, transport_error):
    db = DatabaseManager(str(tmp_path))
    outbox = OutboxV4Service(db, target_chars=250)
    outbox.enqueue(dedupe_key='decision:test', recipient_id='student', event_type='request.rejected', body_text='Nội dung. ' * 100)
    sent = []
    async def send(recipient, text, channel):
        sent.append(text)
        if text.startswith('[Phần 2/'):
            raise transport_error('response lost after provider acceptance')
        return 'accepted'
    for _ in range(4):
        asyncio.run(outbox.deliver_claimed_batch('worker-1', send))
    assert len(sent) == 2
    assert sent[0].startswith('[Phần 1/')
    assert sent[1].startswith('[Phần 2/')
