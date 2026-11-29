import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  isAdminRequiredLabOpsPath,
  proxyLabOps,
  shouldUseSecureCookie
} from '../app/api/labops/_lib';
import { getAvatarInitials } from '../components/user-avatar-profile';
import { mergeMemberWireGuardDevices } from '../features/users/utils/wireguard-devices';

describe('QA Remediation Regressions (RBAC & Identity)', () => {
  it('derives cookie Secure attribute safely across HTTPS reverse proxies and LAN HTTP', () => {
    const httpsForwardedReq = new Request('http://127.0.0.1:3000/api/auth/login', {
      headers: { 'x-forwarded-proto': 'https' }
    });
    const cfHttpsReq = new Request('http://127.0.0.1:3000/api/auth/login', {
      headers: { 'cf-visitor': '{"scheme":"https"}' }
    });
    const lanHttpReq = new Request('http://192.168.1.50:3000/api/auth/login');

    assert.equal(shouldUseSecureCookie(httpsForwardedReq), true);
    assert.equal(shouldUseSecureCookie(cfHttpsReq), true);
    assert.equal(shouldUseSecureCookie(lanHttpReq), false);
  });

  it('enforces admin-only BFF gate on all V4/V5 status, approvals, reject, and KB reindex routes', () => {
    const adminCases: Array<[string, string]> = [
      ['GET', 'ai-assistant/v5/status'],
      ['GET', 'ai-assistant/v5.1/status'],
      ['GET', 'ai-assistant/v4/approvals'],
      ['GET', 'ai-assistant/v5/approvals'],
      ['GET', 'ai-assistant/v5.1/briefing'],
      ['GET', 'ai-assistant/v5.1/work-history'],
      ['GET', 'ai-assistant/v5.1/pending-decisions'],
      ['POST', 'ai-assistant/v5/knowledge/reindex'],
      ['POST', 'ai-assistant/v5/approvals/act5-123/reject'],
      ['POST', 'ai-assistant/v5/approvals/act5-123/approve']
    ];
    for (const [method, path] of adminCases) {
      assert.equal(
        isAdminRequiredLabOpsPath(method, path.split('/')),
        true,
        `Expected admin RBAC for ${method} ${path}`
      );
    }
    assert.equal(isAdminRequiredLabOpsPath('POST', ['ai-assistant', 'command']), false);
    assert.equal(isAdminRequiredLabOpsPath('GET', ['ai-assistant', 'v5', 'capabilities']), false);
    assert.equal(isAdminRequiredLabOpsPath('GET', ['ai-assistant', 'v5.1', 'capabilities']), false);
  });

  it('rejects empty, dot, or slash-injected path segments in proxyLabOps with HTTP 400', async () => {
    const prevSecret = process.env.LABOPS_SESSION_SECRET;
    process.env.LABOPS_SESSION_SECRET = prevSecret || 'test-session-secret';
    try {
      for (const badSegments of [
        ['v2', '.'],
        ['v2', '..'],
        ['v2', ''],
        ['v2', 'hosts/1']
      ]) {
        const res = await proxyLabOps(
          new Request('http://127.0.0.1:3000/api/labops/v2/test'),
          badSegments
        );
        assert.equal(res.status, 400, `Expected 400 for ${JSON.stringify(badSegments)}`);
      }
    } finally {
      if (prevSecret === undefined) delete process.env.LABOPS_SESSION_SECRET;
      else process.env.LABOPS_SESSION_SECRET = prevSecret;
    }
  });

  it('derives consistent two-letter avatar initials for admin, multi-word Vietnamese names, and usernames', () => {
    assert.equal(getAvatarInitials('Quản trị viên LabOps', 'admin'), 'AD');
    assert.equal(getAvatarInitials('Nguyễn Văn An', 'qa_student'), 'NA');
    assert.equal(getAvatarInitials(null, 'qa_researcher'), 'QA');
    assert.equal(getAvatarInitials('', ''), 'CN');
  });

  it('deduplicates stale duplicate WireGuard peers sharing the same device name even with distinct public keys', () => {
    const merged = mergeMemberWireGuardDevices(
      [
        {
          id: '18',
          device_id: '18',
          name: 'chuongbv-Thiết bị chính',
          address: '10.88.40.17',
          public_key: 'pk-old-stale-18',
          status: 'NO_HANDSHAKE',
          enabled: true,
          last_handshake: null
        },
        {
          id: '21',
          device_id: '21',
          name: 'chuongbv-Thiết bị chính',
          address: '10.88.40.20',
          public_key: 'pk-new-active-21',
          status: 'HANDSHAKE_VERIFIED',
          enabled: true,
          last_handshake: '2026-11-28T03:00:00Z'
        },
        {
          id: '22',
          device_id: '22',
          name: 'chuongbv-Laptop',
          address: '10.88.40.21',
          public_key: 'pk-laptop-22',
          status: 'ACTIVE',
          enabled: true,
          last_handshake: '2026-11-28T03:10:00Z'
        }
      ],
      {
        username: 'chuongbv',
        wireguard: { clientIp: '10.88.40.20', status: 'ACTIVE', devices: [] }
      }
    );

    assert.equal(merged.length, 2);
    const primary = merged.find((d) => d.name.includes('Thiết bị chính'));
    assert.ok(primary);
    assert.equal(primary?.deviceId, '21');
    assert.equal(primary?.clientIp, '10.88.40.20');
    assert.ok(merged.some((d) => d.deviceId === '22' && d.name === 'chuongbv-Laptop'));
  });
});
