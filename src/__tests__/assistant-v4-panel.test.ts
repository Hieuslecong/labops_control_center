import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  buildV5RejectEndpoint,
  buildV51ApproveEndpoint,
  buildV51CancelEndpoint,
  extractChatCommandError,
  extractV4ErrorMessage,
  formatAssistantRouteLabel,
  formatV4Scalar,
  normalizeOutboxSummary,
  requiresDashboardStepUp,
  requiresTypedPhrase
} from '../features/ai-assistant/components/assistant-v4-panel';

describe('Assistant V4 Panel Safe Serialization & Outbox Normalization', () => {
  it('safely extracts scalar and nested by_status counters from V4 /health and /metrics outbox payloads', () => {
    const normalized = normalizeOutboxSummary({
      total: 3,
      backlog_count: 1,
      oldest_pending_age_seconds: 12.5,
      by_status: {
        SENT: 2,
        PENDING: 1
      },
      oldest_pending_age_seconds_by_priority: {
        P1: 12.5
      }
    });

    assert.equal(normalized.total, 3);
    assert.equal(normalized.backlogCount, 1);
    assert.equal(normalized.oldestPendingAgeSeconds, 12.5);
    assert.deepEqual(normalized.byStatus, [
      ['SENT', 2],
      ['PENDING', 1]
    ]);
    assert.deepEqual(normalized.oldestByPriority, [['P1', 12.5]]);
  });

  it('handles empty or null outbox objects cleanly without throwing', () => {
    assert.deepEqual(normalizeOutboxSummary(null), {
      total: 0,
      backlogCount: 0,
      oldestPendingAgeSeconds: 0,
      byStatus: [],
      oldestByPriority: []
    });
    assert.deepEqual(
      normalizeOutboxSummary({
        total: 0,
        by_status: {},
        oldest_pending_age_seconds_by_priority: {}
      }),
      {
        total: 0,
        backlogCount: 0,
        oldestPendingAgeSeconds: 0,
        byStatus: [],
        oldestByPriority: []
      }
    );
  });

  it('never passes raw objects through formatV4Scalar or extractV4ErrorMessage', () => {
    assert.equal(formatV4Scalar(null), '—');
    assert.equal(formatV4Scalar(42), '42');
    assert.equal(formatV4Scalar({ nested: true }), '{"nested":true}');
    assert.equal(formatV4Scalar(['a', { b: 1 }]), 'a, {"b":1}');

    assert.equal(
      extractV4ErrorMessage({ detail: [{ msg: 'Field required' }] }, 422),
      'Field required'
    );
    assert.equal(
      extractV4ErrorMessage({ detail: { code: 'E_TEST', message: 'Invalid state' } }, 400),
      'E_TEST: Invalid state'
    );
    assert.equal(extractV4ErrorMessage({}, 500), 'HTTP 500');
  });

  it('builds V5 reject endpoints and extracts chat HTTP errors cleanly', () => {
    assert.equal(buildV5RejectEndpoint('act5-123'), 'ai-assistant/v5/approvals/act5-123/reject');
    assert.equal(
      buildV51ApproveEndpoint('plan51-abc'),
      'ai-assistant/v5.1/plans/plan51-abc/approve'
    );
    assert.equal(buildV51CancelEndpoint('plan51-abc'), 'ai-assistant/v5.1/plans/plan51-abc/cancel');
    assert.equal(
      extractChatCommandError({ detail: 'Quyền truy cập bị từ chối' }, 403),
      'Quyền truy cập bị từ chối'
    );
    assert.equal(extractChatCommandError({ error: 'RATE_LIMITED' }, 429), 'RATE_LIMITED');
    assert.equal(extractChatCommandError({}, 502), 'HTTP 502');

    assert.equal(formatAssistantRouteLabel('v5'), 'LabOps Personal AI V5');
    assert.equal(formatAssistantRouteLabel('v5_shadow'), 'LabOps Personal AI V5 (Shadow)');
    assert.equal(formatAssistantRouteLabel('v5_1_native'), 'LabOps Operations V5.1 (Native)');
    assert.equal(formatAssistantRouteLabel('v5_1_zeroclaw'), 'LabOps Operations V5.1 (ZeroClaw)');
    assert.equal(formatAssistantRouteLabel('v5_1_shadow'), 'LabOps Operations V5.1 (Shadow)');
    assert.equal(formatAssistantRouteLabel('v4'), 'LabOps Personal AI V4');
    assert.equal(formatAssistantRouteLabel(undefined), 'LabOps AI Assistant');
  });

  it('requires Step-Up and typed phrase consistently for V5.1 PLAN_V51 R3/R4 as well as V4/V5 proposals', () => {
    assert.equal(
      requiresDashboardStepUp({
        policy_revision: 'v5.1',
        unit_kind: 'PLAN_V51',
        risk_tier: 'R2',
        confirmation_mode: 'DASHBOARD_ONE_CLICK'
      }),
      false
    );
    assert.equal(
      requiresDashboardStepUp({
        policy_revision: 'v5.1',
        unit_kind: 'PLAN_V51',
        risk_tier: 'R3',
        confirmation_mode: 'DASHBOARD_STEP_UP'
      }),
      true
    );
    assert.equal(
      requiresDashboardStepUp({
        policy_revision: 'v5.1',
        unit_kind: 'PLAN_V51',
        risk_tier: 'R4',
        confirmation_mode: 'DASHBOARD_STEP_UP',
        typed_phrase_required: 'CONFIRM DELETE tungtt'
      }),
      true
    );
    assert.equal(
      requiresTypedPhrase({
        policy_revision: 'v5.1',
        unit_kind: 'PLAN_V51',
        risk_tier: 'R4',
        typed_phrase_required: 'CONFIRM DELETE tungtt'
      }),
      true
    );
    assert.equal(
      requiresTypedPhrase({
        policy_revision: 'v5.1',
        unit_kind: 'PLAN_V51',
        risk_tier: 'R3',
        typed_phrase_required: null
      }),
      false
    );
  });
});
