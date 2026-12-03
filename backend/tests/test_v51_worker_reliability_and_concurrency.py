"""
Phase P1 Verification — Worker Decoupling, Durable Crash Recovery, Concurrency, Deadlines & 9Router Telemetry.
All tests run in isolated tmp_path environments without touching production DB, .env.local, or live processes.
"""
from __future__ import annotations

import asyncio
import io
import os
import sys
import threading
import time
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List

import pytest

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app.db.models import V4MessageInboxRecord  # noqa: E402
from app.services.assistant_v4.config import AssistantV4Config  # noqa: E402
from app.services.assistant_v4.facade import AssistantV4Facade  # noqa: E402
from app.services.assistant_v5.runtime.base import TurnRequest  # noqa: E402
from app.services.assistant_v5.runtime.native_v51_adapter import NativeV51Adapter  # noqa: E402
from app.services.assistant_v5.runtime.session_broker import ActiveRunBroker  # noqa: E402
from app.services.zalo_assistant.ai_gateway_client import AIGatewayClient  # noqa: E402
from app.services.zalo_assistant.identity_rbac import ZaloIdentityRBACService, ZaloPrincipal  # noqa: E402
from app.services.zalo_assistant.incident_engine import UnifiedIncidentEngine  # noqa: E402
from app.services.zalo_assistant.telemetry_collector import UnifiedTelemetryCollector  # noqa: E402
from app.services.zalo_assistant.worker import ZaloPollingWorker  # noqa: E402
from app.services.zalo_assistant.service import ZaloAssistantService  # noqa: E402


@pytest.fixture(autouse=True)
def _isolate_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LABOPS_DATA_DIR", str(tmp_path / "iso_data"))
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'iso_test.sqlite3'}")


class _FakeBot:
    def __init__(self, *, fail_send_once: bool = False, timeout_send: bool = False) -> None:
        self.sent: List[Dict[str, str]] = []
        self.fail_send_once = fail_send_once
        self.timeout_send = timeout_send
        self._attempts = 0

    async def get_me(self):
        return SimpleNamespace(display_name="LabOpsTestBot", id="bot-1", account_type="OFFICIAL")

    async def send_message(self, *, chat_id: str, text: str):
        self._attempts += 1
        if self.timeout_send:
            raise TimeoutError("Zalo transport timed out")
        if self.fail_send_once and self._attempts == 1:
            raise RuntimeError("Transient send failure")
        self.sent.append({"chat_id": chat_id, "text": text})
        return SimpleNamespace(message_id=f"zmsg-{self._attempts}")


def _build_worker_env(tmp_path: Path):
    data_dir = str(tmp_path / "worker_data")
    svc = ZaloAssistantService(data_dir=data_dir)
    # Configure authorized admin for tests cleanly in isolated tmp DB
    svc.bot_engine.authorized_users = ["adm-chat-1", "adm-chat-2"]
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="adm-chat-1",
        username="admin",
        member_id="mem-admin",
        role="ADMIN",
        display_name="Admin 1",
    )
    svc.identity_rbac.admin_bind_identity(
        zalo_user_id="adm-chat-2",
        username="admin2",
        member_id="mem-admin-2",
        role="ADMIN",
        display_name="Admin 2",
    )
    svc.v4.config = svc.v4.config.model_copy(
        update={
            "enabled": True,
            "v5_enabled": True,
            "v5_1_enabled": True,
            "execution_ownership": "V5_ACTIVE",
            "natural_language": True,
        }
    )
    worker = ZaloPollingWorker(service_instance=svc)
    return svc, worker


def test_p1_no_double_call_on_exception_and_deadline_enforced(tmp_path: Path) -> None:
    svc, _ = _build_worker_env(tmp_path)
    adm = ZaloPrincipal("adm-1", "admin", "mem-adm", "ADMIN", "Admin", True, True)
    call_count = 0

    class _CountingTimeoutAIClient:
        paid_fallback = False
        last_call_telemetry: Dict[str, Any] = {}

        def generate_with_tools(self, messages, *, tools, temperature=0.1, max_tokens=900, deadline_monotonic=None):
            nonlocal call_count
            call_count += 1
            raise TimeoutError("SIMULATED_9ROUTER_TIMEOUT")

    svc.v4.v51_router.native_adapter.ai_client = _CountingTimeoutAIClient()
    res = svc.v4.v51_router.handle_message(
        text="tại sao GPU trên workstation nóng vậy",
        principal=adm,
        channel="zalo",
        chat_id="adm-chat-1",
    )
    assert call_count == 1, f"Must never call LLM twice on exception, got {call_count}"
    assert res["intent"] == "RUNTIME_TIMEOUT"
    assert res["task_result"]["status"] == "UNKNOWN"
    assert "latency_breakdown_ms" in res


def test_p1_expired_deadline_fails_fast_and_cancels_late_candidates(tmp_path: Path) -> None:
    svc, _ = _build_worker_env(tmp_path)
    adm = ZaloPrincipal("adm-1", "admin", "mem-adm", "ADMIN", "Admin", True, True)

    # Expired deadline at ingress -> fails immediately without extending time budget
    r_exp = svc.v4.v51_router.handle_message(
        text="kiểm tra nhiệt độ GPU",
        principal=adm,
        channel="zalo",
        chat_id="adm-chat-1",
        deadline_monotonic=time.monotonic() - 1.0,
    )
    assert r_exp["intent"] == "RUNTIME_TIMEOUT"
    assert r_exp["task_result"]["status"] == "UNKNOWN"

    # Simulate late candidate after run cancelled/revoked
    sess = svc.v4.v51_router.broker.get_or_create_session(principal=adm, channel="zalo", chat_id="adm-chat-1", mode="active_approved")
    binding = svc.v4.v51_router.broker.acquire_run(
        principal=adm,
        session_id=sess.session_id,
        mode="active_approved",
        channel="zalo",
        chat_id="adm-chat-1",
        deadline_monotonic=time.monotonic() + 10.0,
    )
    svc.v4.v51_router.broker.cancel_run(binding.run_id)
    ev = svc.v4.v51_router.registry.call_tool(
        "draft_action_candidate",
        {"operation": "ack_incident", "target_id": "inc-1", "parameters": {}},
        binding,
    )
    svc.v4.v51_router.broker.finish_run(binding.run_id)
    assert ev["status"] == "DENIED"
    assert ev["error_code"] == "MCP_RUN_REVOKED"
    assert binding.draft_candidates == []


def test_p1_broker_native_concurrency_session_order_and_target_lock() -> None:
    broker = ActiveRunBroker(max_concurrent_native=2, max_concurrent_zeroclaw=1)
    adm1 = ZaloPrincipal("adm-1", "admin1", "m1", "ADMIN", "A1", True, True)
    adm2 = ZaloPrincipal("adm-2", "admin2", "m2", "ADMIN", "A2", True, True)
    s1 = broker.get_or_create_session(principal=adm1, channel="zalo", chat_id="c1", mode="active_approved")
    s2 = broker.get_or_create_session(principal=adm2, channel="zalo", chat_id="c2", mode="active_approved")

    # 2 different sessions run concurrently cleanly when max_concurrent_native=2
    b1 = broker.acquire_run(principal=adm1, session_id=s1.session_id, mode="active_approved", channel="zalo", chat_id="c1", runtime_kind="native")
    b2 = broker.acquire_run(principal=adm2, session_id=s2.session_id, mode="active_approved", channel="zalo", chat_id="c2", runtime_kind="native")
    assert b1.run_id != b2.run_id
    broker.finish_run(b1.run_id)
    broker.finish_run(b2.run_id)

    # ZeroClaw remains strictly serialized at Semaphore(1)
    bz1 = broker.acquire_run(principal=adm1, session_id=s1.session_id, mode="active_approved", channel="zalo", chat_id="c1", runtime_kind="zeroclaw")
    assert broker.max_concurrent_zeroclaw == 1
    broker.finish_run(bz1.run_id)

    # Target-level lock prevents concurrent target mutation race
    with broker.acquire_target_lock("member", "tungtt", timeout_s=1.0):
        with pytest.raises(TimeoutError, match="TARGET_LOCK_BUSY"):
            # Must run in another thread because same-thread RLock is reentrant
            err_box: List[Exception] = []

            def _t():
                try:
                    with broker.acquire_target_lock("member", "tungtt", timeout_s=0.15):
                        pass
                except Exception as exc:
                    err_box.append(exc)

            th = threading.Thread(target=_t)
            th.start()
            th.join(timeout=2.0)
            if err_box:
                raise err_box[0]


def test_p1_9router_category_aware_health_tracker_and_telemetry(monkeypatch: pytest.MonkeyPatch) -> None:
    gw = AIGatewayClient(base_url="http://127.0.0.1:20128/v1", model="model_free", api_key="k", timeout=5)

    def _fake_urlopen(req, timeout=5):
        body = req.data.decode("utf-8")
        if '"model": "model_free"' in body:
            hdrs = {"Retry-After": "12"}
            raise urllib.error.HTTPError(req.full_url, 429, "Rate limited", hdrs, io.BytesIO(b"rate_limit"))
        if '"model": "nous/tencent/hy4-flash:free"' in body:
            raise urllib.error.HTTPError(req.full_url, 400, "Bad Request", {}, io.BytesIO(b"tool schema unsupported"))

        class _Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return (
                    '{"model":"nous/stepfun/step-3.7-flash:free","choices":[{"message":{"content":"Dạ Sếp, GPU ổn ạ."}}],'
                    '"usage":{"prompt_tokens":110,"completion_tokens":14}}'
                ).encode("utf-8")

        return _Resp()

    monkeypatch.setattr("urllib.request.urlopen", _fake_urlopen)
    out = gw.generate_with_tools([{"role": "user", "content": "check"}], tools=[{"type": "function", "function": {"name": "get_gpu_metrics"}}])
    assert out["content"] == "Dạ Sếp, GPU ổn ạ."
    assert gw.last_call_telemetry["actual_model"] == "nous/stepfun/step-3.7-flash:free"
    assert gw.last_call_telemetry["provider"] == "nous"
    assert gw.last_call_telemetry["prompt_tokens"] == 110
    assert gw.last_call_telemetry["completion_tokens"] == 14
    assert gw.last_call_telemetry["network_attempts"] >= 3
    # Rate-limited primary and unsupported-tool-calling backup enter distinct category cooldowns
    assert not gw._health_tracker.is_healthy("model_free", needs_tools=True)
    assert not gw._health_tracker.is_healthy("nous/tencent/hy4-flash:free", needs_tools=True)
    assert gw._health_tracker.is_healthy("nous/tencent/hy4-flash:free", needs_tools=False)


def test_p1_worker_non_blocking_monitoring_crash_recovery_and_shutdown(tmp_path: Path) -> None:
    svc, worker = _build_worker_env(tmp_path)

    # 1. Slow LLM chat consumer must NOT block periodic monitoring & outbox delivery
    monitoring_ticks: List[float] = []

    async def _slow_process(bot, **kwargs):
        await asyncio.sleep(0.35)
        return {"success": True, "reply": "ok"}

    async def _fast_mon(bot):
        monitoring_ticks.append(time.monotonic())

    worker.process_incoming_message = _slow_process  # type: ignore[method-assign]
    worker.run_periodic_monitoring_and_outbox = _fast_mon  # type: ignore[method-assign]

    async def _run_hol_check():
        upd = SimpleNamespace(
            update_id=101,
            message=SimpleNamespace(
                message_id="msg-hol-1",
                text="aloo",
                chat=SimpleNamespace(id="adm-chat-1"),
                from_user=SimpleNamespace(id="adm-chat-1", display_name="Admin"),
                date=datetime.now(timezone.utc),
            ),
        )
        t0 = time.monotonic()
        next_off, items = await worker.ingest_polling_updates([upd], bot_name="testbot", current_offset=100)
        assert next_off == 102
        assert len(items) == 1
        assert worker.dispatch_chat_item(_FakeBot(), items[0]) is True
        await worker.run_periodic_monitoring_and_outbox(_FakeBot())
        mon_elapsed = time.monotonic() - t0
        assert mon_elapsed < 0.25, f"Monitoring was blocked by slow chat consumer ({mon_elapsed:.3f}s)"
        # Duplicate inbound event must be suppressed by durable inbox BEFORE claiming
        _, dup_items = await worker.ingest_polling_updates([upd], bot_name="testbot", current_offset=next_off)
        assert dup_items == []
        await worker.stop_and_drain(timeout_s=2.0)

    asyncio.run(_run_hol_check())
    assert len(monitoring_ticks) == 1

    # 2. Cursor NOT advanced if durable ingest fails
    svc2, worker2 = _build_worker_env(tmp_path / "c2")
    orig_ingest = svc2.v4.inbox.ingest_message
    svc2.v4.inbox.ingest_message = lambda **kw: (_ for _ in ()).throw(RuntimeError("DB disk IO fail"))  # type: ignore[method-assign]
    upd_fail = SimpleNamespace(
        update_id=200,
        message=SimpleNamespace(
            message_id="msg-cur-fail",
            text="test",
            chat=SimpleNamespace(id="adm-chat-1"),
            from_user=SimpleNamespace(id="adm-chat-1", display_name="Admin"),
        ),
    )
    off_after, items_after = asyncio.run(worker2.ingest_polling_updates([upd_fail], bot_name="b", current_offset=200))
    assert off_after == 200
    assert items_after == []
    svc2.v4.inbox.ingest_message = orig_ingest

    # 3. Crash after ingest BEFORE claim + Crash after claim with stale expired lease -> recovered cleanly!
    inb1 = svc2.v4.inbox.ingest_message(
        channel="zalo", bot_id="b", external_message_id="m-rec-1", chat_id="adm-chat-1", sender_id="adm-chat-1", text="aloo"
    )
    inb2 = svc2.v4.inbox.ingest_message(
        channel="zalo", bot_id="b", external_message_id="m-rec-2", chat_id="adm-chat-2", sender_id="adm-chat-2", text="bạn là ai"
    )
    claimed2 = svc2.v4.inbox.claim_inbox_message(inb2["inbox_id"], worker_id="dead-worker", lease_seconds=30)
    assert claimed2 is not None
    # Simulate dead-worker crash & expired lease
    with svc2.db.session_scope() as s:
        row2 = s.get(V4MessageInboxRecord, inb2["inbox_id"])
        assert row2 is not None
        row2.lease_until = datetime.now(timezone.utc) - timedelta(seconds=10)

    fake_bot = _FakeBot()

    async def _run_recovery():
        cnt = await worker2.recover_pending_inbox_items(fake_bot, limit=10)
        assert cnt == 2
        await worker2.stop_and_drain(timeout_s=3.0)

    asyncio.run(_run_recovery())
    assert len(fake_bot.sent) == 2

    # 4. Crash/timeout during outbound send marks DELIVERY_UNKNOWN in durable inbox (not retried blindly)
    inb_unk = svc2.v4.inbox.ingest_message(
        channel="zalo", bot_id="b", external_message_id="m-timeout-send", chat_id="adm-chat-1", sender_id="adm-chat-1", text="aloo"
    )
    timeout_bot = _FakeBot(timeout_send=True)
    res_unk = asyncio.run(
        worker2._consume_ingested_message(
            timeout_bot,
            {
                "inbox_id": inb_unk["inbox_id"],
                "raw_text": "aloo",
                "text": "aloo",
                "chat_id": "adm-chat-1",
                "sender_id": "adm-chat-1",
                "sender_name": "Admin",
                "message_id": "m-timeout-send",
            },
        )
    )
    assert res_unk["error"] == "DELIVERY_UNKNOWN"
    with svc2.db.session_scope() as s:
        row_unk = s.get(V4MessageInboxRecord, inb_unk["inbox_id"])
        assert row_unk is not None and row_unk.state == "DELIVERY_UNKNOWN"



def test_zalo_webhook_ingestion_dedup_and_secret_verification(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from app.api.v1.endpoints import ai_assistant as ai_ep

    svc, _ = _build_worker_env(tmp_path)
    monkeypatch.setattr(ai_ep, "zalo_assistant_service", svc)
    monkeypatch.setenv("ZALO_WEBHOOK_SECRET", "test-zalo-wh-secret-123")

    app = FastAPI()
    app.include_router(ai_ep.router, prefix="/api/v1/ai-assistant")
    client = TestClient(app)

    payload = {
        "update_id": 9001,
        "message": {
            "message_id": "zwh-msg-1",
            "text": "aloo",
            "chat": {"id": "adm-chat-1"},
            "from": {"id": "adm-chat-1", "display_name": "Admin 1"},
        },
    }

    r_bad = client.post("/api/v1/ai-assistant/zalo/webhook", json=payload, headers={"X-Bot-Api-Secret-Token": "wrong"})
    assert r_bad.status_code == 403

    r_ok = client.post("/api/v1/ai-assistant/zalo/webhook", json=payload, headers={"X-Bot-Api-Secret-Token": "test-zalo-wh-secret-123"})
    assert r_ok.status_code == 200
    assert r_ok.json()["ingested"] is True
    assert r_ok.json()["duplicate"] is False

    r_dup = client.post("/api/v1/ai-assistant/zalo/webhook", json=payload, headers={"X-Bot-Api-Secret-Token": "test-zalo-wh-secret-123"})
    assert r_dup.status_code == 200
    assert r_dup.json()["duplicate"] is True


def test_worker_webhook_mode_consumes_without_polling_and_sweeps_expired_proposals(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import types
    from app.db.models import V4ActionProposalRecord

    svc, worker = _build_worker_env(tmp_path)
    monkeypatch.setenv("ZALO_INGEST_MODE", "webhook")
    monkeypatch.setenv("ZALO_WEBHOOK_URL", "https://example.invalid/api/v1/ai-assistant/zalo/webhook")
    monkeypatch.setenv("ZALO_WEBHOOK_SECRET", "sec-123")
    worker.ingest_mode = "webhook"
    worker.webhook_url = "https://example.invalid/api/v1/ai-assistant/zalo/webhook"
    worker.webhook_secret = "sec-123"
    worker.bot_token = "fake-token"

    with svc.db.session_scope() as s:
        s.add(
            V4ActionProposalRecord(
                action_id="plan51-exp-sweep-1",
                actor_id="admin",
                actor_role="ADMIN",
                chat_id="adm-chat-1",
                action_type="stop_process",
                risk_tier="R3",
                target_type="PROCESS",
                target_id="ws:host:123:1",
                canonical_args_json={"steps": []},
                canonical_args_hash="a" * 64,
                expires_at=datetime.now(timezone.utc) - timedelta(minutes=5),
                state="PENDING_CONFIRMATION",
                version=1,
                idempotency_key="v51:plan51-exp-sweep-1",
                unit_kind="PLAN_V51",
                confirmation_mode="DASHBOARD_STEP_UP",
                policy_revision="v5.1",
            )
        )

    svc.v4.inbox.ingest_message(
        channel="zalo",
        bot_id="webhook",
        external_message_id="wh-consumable-1",
        chat_id="adm-chat-1",
        sender_id="adm-chat-1",
        text="aloo",
        payload_meta={"sender_name": "Admin 1", "message_id": "wh-consumable-1"},
    )

    class _WebhookBot(_FakeBot):
        def __init__(self):
            super().__init__()
            self.webhook_set_to = None

        async def get_webhook_info(self):
            return SimpleNamespace(url="")

        async def set_webhook(self, *, url: str, secret_token: str):
            self.webhook_set_to = (url, secret_token)
            return True

        async def get_update(self, *a, **kw):
            raise AssertionError("get_update must NOT be called in webhook mode!")

    wb = _WebhookBot()

    class _FakeZaloBotMod(types.ModuleType):
        def Bot(self, token: str):
            return wb

    monkeypatch.setitem(sys.modules, "zalo_bot", _FakeZaloBotMod("zalo_bot"))

    async def _run_short():
        async def _stop_soon():
            for _ in range(25):
                if wb.sent:
                    break
                await asyncio.sleep(0.1)
            worker.stop()

        await asyncio.gather(worker.start(), _stop_soon())

    asyncio.run(_run_short())
    assert wb.webhook_set_to == ("https://example.invalid/api/v1/ai-assistant/zalo/webhook", "sec-123")
    assert len(wb.sent) >= 1
    with svc.db.session_scope() as s:
        rec = s.get(V4ActionProposalRecord, "plan51-exp-sweep-1")
        assert rec is not None and rec.state == "EXPIRED"
