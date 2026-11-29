import { auth } from '@clerk/nextjs/server';
import { cookies } from 'next/headers';
import { NextResponse } from 'next/server';
import { getLocalSession } from '@/lib/auth-guard';
import { signSessionCookieToken } from '@/lib/session-token';

export function shouldUseSecureCookie(request: Request): boolean {
  const override = (process.env.LABOPS_COOKIE_SECURE || '').trim().toLowerCase();
  if (override === 'true' || override === '1') return true;
  if (override === 'false' || override === '0') return false;

  const forwardedProto = request.headers
    .get('x-forwarded-proto')
    ?.split(',')[0]
    ?.trim()
    .toLowerCase();
  if (forwardedProto) {
    return forwardedProto === 'https';
  }

  const cfVisitor = request.headers.get('cf-visitor');
  if (cfVisitor) {
    try {
      const parsed = JSON.parse(cfVisitor) as { scheme?: string };
      if (parsed?.scheme) {
        return parsed.scheme.toLowerCase() === 'https';
      }
    } catch {
      if (/"scheme"\s*:\s*"https"/i.test(cfVisitor)) {
        return true;
      }
    }
  }

  try {
    return new URL(request.url).protocol === 'https:';
  } catch {
    return process.env.NODE_ENV === 'production';
  }
}

/**
 * BFF LabOps V2: mọi lời gọi từ trình duyệt tới backend đi qua đây.
 * - Danh tính và vai trò lấy từ phiên HMAC labops_session hoặc Clerk phía server, KHÔNG từ client header.
 * - Gắn Bearer token đã ký (ưu tiên rawToken để hỗ trợ thu hồi JTI khi logout/suspend).
 * - Kiểm tra Same-Origin CSRF & RBAC theo từng tuyến đường nhạy cảm.
 */

export function issueLabOpsToken(
  username: string,
  role: 'ADMIN' | 'RESEARCHER',
  secret: string
): string {
  return signSessionCookieToken({ username, role, ttlSeconds: 300, secret });
}

const ALLOWED_PATH = /^[a-zA-Z0-9_\-/.:]+$/;

export function validateSameOriginMutation(request: Request): boolean {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD' || method === 'OPTIONS') {
    return true;
  }

  const allowedOrigins = new Set<string>(['https://aiotserver.fitdnu.id.vn']);
  try {
    allowedOrigins.add(new URL(request.url).origin);
  } catch {
    return false;
  }

  const configuredCors = process.env.LABOPS_CORS_ORIGINS || '';
  for (const entry of configuredCors.split(',')) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    try {
      allowedOrigins.add(new URL(trimmed).origin);
    } catch {
      // ignore invalid origin entries
    }
  }

  for (const headerName of ['x-forwarded-host', 'host']) {
    const rawHeader = request.headers.get(headerName);
    if (!rawHeader) continue;
    const firstHost = rawHeader.split(',')[0]?.trim();
    if (!firstHost || /\s|[/\\]/.test(firstHost)) continue;
    allowedOrigins.add(`https://${firstHost}`);
    allowedOrigins.add(`http://${firstHost}`);
    const colonIdx = firstHost.lastIndexOf(':');
    if (colonIdx > 0 && !firstHost.endsWith(']')) {
      const bareHost = firstHost.slice(0, colonIdx).trim();
      if (bareHost) {
        allowedOrigins.add(`https://${bareHost}`);
        allowedOrigins.add(`http://${bareHost}`);
      }
    }
  }

  const originHeader = request.headers.get('origin');
  if (originHeader) {
    return allowedOrigins.has(originHeader);
  }
  const refererHeader = request.headers.get('referer');
  if (refererHeader) {
    try {
      return allowedOrigins.has(new URL(refererHeader).origin);
    } catch {
      return false;
    }
  }
  return false;
}

export function isAdminRequiredLabOpsPath(method: string, segments: string[]): boolean {
  const m = method.toUpperCase();
  const p = segments.join('/').replace(/^\/+|\/+$/g, '');

  if (p === 'users' || p.startsWith('users/')) return true;
  if (p.startsWith('admin/') || p.startsWith('ssh/') || p.startsWith('access/')) return true;
  if (
    p === 'audit-logs' ||
    p.startsWith('audit-logs/') ||
    p === 'events' ||
    p.startsWith('events/')
  ) {
    return true;
  }
  if (
    p === 'storage-pools' ||
    p.startsWith('storage-pools/') ||
    p === 'workspaces' ||
    p.startsWith('workspaces/')
  ) {
    return true;
  }
  if (
    p === 'ai-assistant/overview' ||
    p === 'ai-assistant/config' ||
    p === 'ai-assistant/tools' ||
    p === 'ai-assistant/history' ||
    p === 'ai-assistant/reports' ||
    p.startsWith('ai-assistant/reports/') ||
    p.startsWith('ai-assistant/daily-brief/') ||
    p === 'ai-assistant/identity-links' ||
    p.startsWith('ai-assistant/identity-links/') ||
    p === 'ai-assistant/subscriptions' ||
    p.startsWith('ai-assistant/subscriptions/') ||
    (m !== 'GET' && /^ai-assistant\/incidents\/[^/]+\/resolve$/.test(p)) ||
    p === 'ai-assistant/v4/metrics' ||
    p === 'ai-assistant/v4/connectors' ||
    p === 'ai-assistant/v4/events/coverage' ||
    p === 'ai-assistant/v4/investigations' ||
    p.startsWith('ai-assistant/v4/investigations/') ||
    p === 'ai-assistant/v4/retention/run' ||
    p.startsWith('ai-assistant/v4/retention/') ||
    p === 'ai-assistant/v4/config/reload' ||
    p.startsWith('ai-assistant/v4/config/') ||
    p === 'ai-assistant/v4/approvals' ||
    (m !== 'GET' && /^ai-assistant\/v4\/approvals\/[^/]+\/confirm$/.test(p)) ||
    p === 'ai-assistant/v5/status' ||
    p === 'ai-assistant/v5/metrics' ||
    p === 'ai-assistant/v5/executions' ||
    p === 'ai-assistant/v5/audits' ||
    p === 'ai-assistant/v5/knowledge/health' ||
    p === 'ai-assistant/v5/knowledge/reindex' ||
    p === 'ai-assistant/v5/approvals' ||
    (m !== 'GET' && /^ai-assistant\/v5\/approvals\/[^/]+\/(approve|reject)$/.test(p)) ||
    p === 'ai-assistant/v5.1/status' ||
    p === 'ai-assistant/v5.1/briefing' ||
    p === 'ai-assistant/v5.1/work-history' ||
    p === 'ai-assistant/v5.1/pending-decisions' ||
    p === 'ai-assistant/v5.1/plans' ||
    /^ai-assistant\/v5\.1\/plans\/[^/]+$/.test(p) ||
    (m !== 'GET' && /^ai-assistant\/v5\.1\/plans\/[^/]+\/(approve|cancel)$/.test(p)) ||
    (m !== 'GET' && /^ai-assistant\/v5\.1\/executions\/[^/]+\/reconcile$/.test(p))
  ) {
    return true;
  }
  if (
    p === 'repositories/audit' ||
    (m !== 'GET' && /^repositories\/requests\/[^/]+\/(decision|rescan)$/.test(p))
  ) {
    return true;
  }
  if (
    p === 'jobs/snapshot' ||
    p === 'jobs/snapshot/export.csv' ||
    p === 'jobs/analytics' ||
    p === 'jobs/history' ||
    p === 'jobs/events' ||
    /^jobs\/[^/]+\/detail$/.test(p)
  ) {
    return true;
  }
  if (m !== 'GET' && /^processes\/.+\/(stop|kill|v31-action)$/.test(p)) {
    return true;
  }
  if (
    p === 'v2/containers/summary' ||
    p === 'v2/reconcile' ||
    (m !== 'GET' && (p === 'v2/hosts' || p === 'v2/workspaces'))
  ) {
    return true;
  }
  if (p === 'v2/vpn/devices' || p === 'v2/vpn/overview') return true;
  if (/^v2\/members\/[^/]+\/(suspend|archive|delete-preview)$/.test(p)) return true;
  if (m === 'DELETE' && /^v2\/members\/[^/]+$/.test(p)) return true;
  if (m !== 'GET' && /^v2\/members\/[^/]+\/devices(\/.*)?$/.test(p)) return true;
  if (
    p === 'v2/ssh-access/provision' ||
    /^v2\/ssh-access\/[^/]+\/(claim-key-bundle|claim-secrets|rotate-key|reissue-temp-password|revoke|terminate-sessions)$/.test(
      p
    )
  ) {
    return true;
  }
  return false;
}

async function readZaloInviteCookie(): Promise<{
  requestId: string;
  token: string;
} | null> {
  try {
    const cookieStore = await cookies();
    const raw = cookieStore.get('labops_zalo_invite')?.value;
    if (!raw) return null;
    const parsed = JSON.parse(raw) as { requestId?: unknown; token?: unknown };
    if (
      typeof parsed?.requestId === 'string' &&
      parsed.requestId &&
      typeof parsed?.token === 'string' &&
      parsed.token
    ) {
      return { requestId: parsed.requestId, token: parsed.token };
    }
  } catch {
    // ignore malformed cookie
  }
  return null;
}

export async function proxyLabOps(
  request: Request,
  segments: string[],
  options: { requireAdmin?: boolean } = {}
): Promise<Response> {
  const rawBackend = (process.env.LABOPS_BACKEND_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');
  const apiBase = rawBackend.endsWith('/api/v1') ? rawBackend : `${rawBackend}/api/v1`;
  const secret = process.env.LABOPS_SESSION_SECRET || process.env.LABOPS_AUTH_SECRET;
  if (!secret) {
    return NextResponse.json(
      { detail: 'Backend LabOps chưa cấu hình LABOPS_SESSION_SECRET' },
      { status: 503 }
    );
  }

  if (!validateSameOriginMutation(request)) {
    return NextResponse.json(
      { detail: 'Nguồn yêu cầu (Origin/Referer) không hợp lệ' },
      { status: 403 }
    );
  }

  let normalizedSegments: string[];
  try {
    normalizedSegments = segments.map((s) => decodeURIComponent(s));
  } catch {
    return NextResponse.json({ detail: 'Đường dẫn API không hợp lệ' }, { status: 400 });
  }
  const path = normalizedSegments.join('/').replace(/^\/+/, '');
  if (
    !path ||
    !ALLOWED_PATH.test(path) ||
    normalizedSegments.some(
      (s) =>
        !s || s === '.' || s === '..' || s.includes('..') || s.includes('/') || s.includes('\\')
    )
  ) {
    return NextResponse.json({ detail: 'Đường dẫn API không hợp lệ' }, { status: 400 });
  }

  const localSession = await getLocalSession();
  let username: string;
  let role: 'ADMIN' | 'RESEARCHER';
  let bearerToken: string;

  if (localSession) {
    ({ username, role } = localSession);
    bearerToken = localSession.rawToken || issueLabOpsToken(username, role, secret);
  } else {
    let session: Awaited<ReturnType<typeof auth>>;
    try {
      session = await auth();
    } catch {
      return NextResponse.json({ detail: 'Xác thực Clerk chưa được cấu hình' }, { status: 503 });
    }
    const { userId, orgId, has, sessionClaims } = session;
    if (!userId) return NextResponse.json({ detail: 'Yêu cầu đăng nhập' }, { status: 401 });
    const metadataRole = String(
      (sessionClaims?.metadata as { role?: string } | undefined)?.role ||
        (sessionClaims?.publicMetadata as { role?: string } | undefined)?.role ||
        ''
    ).toUpperCase();
    role =
      metadataRole === 'ADMIN' || (orgId && typeof has === 'function' && has({ role: 'org:admin' }))
        ? 'ADMIN'
        : 'RESEARCHER';
    username =
      (sessionClaims?.username as string | undefined) ||
      (sessionClaims?.email as string | undefined)?.split('@')[0] ||
      userId;
    bearerToken = issueLabOpsToken(username, role, secret);
  }

  const method = request.method.toUpperCase();
  if (
    (options.requireAdmin || isAdminRequiredLabOpsPath(method, normalizedSegments)) &&
    role !== 'ADMIN'
  ) {
    return NextResponse.json(
      { detail: 'Chỉ quản trị viên LabOps được phép thực hiện thao tác này' },
      { status: 403 }
    );
  }

  const search = new URL(request.url).search;
  const controller = new AbortController();
  const timeoutTimer = setTimeout(() => controller.abort(), 30_000);
  try {
    let upstreamSearch = search;
    let body = method === 'GET' || method === 'HEAD' ? undefined : await request.text();
    const idem = request.headers.get('idempotency-key');
    const stepUpToken =
      request.headers.get('x-step-up-token') || request.headers.get('x-labops-step-up-token');
    let usedZaloInviteCookie = false;

    if (path === 'admin/approval-invitations/verify' && method === 'GET') {
      const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search);
      if (!params.get('token')) {
        const inviteCookie = await readZaloInviteCookie();
        const targetRequestId = params.get('request_id');
        if (inviteCookie && targetRequestId && inviteCookie.requestId === targetRequestId) {
          params.set('token', inviteCookie.token);
          upstreamSearch = `?${params.toString()}`;
        }
      }
    }

    const decisionMatch =
      method === 'POST'
        ? /^admin\/ssh-requests\/([^/]+)\/(approve|reject|request-info)$/.exec(path)
        : null;
    if (decisionMatch && !stepUpToken) {
      let targetRequestId = decisionMatch[1];
      try {
        targetRequestId = decodeURIComponent(targetRequestId);
      } catch {
        // keep raw segment
      }
      const inviteCookie = await readZaloInviteCookie();
      if (inviteCookie && inviteCookie.requestId === targetRequestId) {
        try {
          const parsedBody = (body ? JSON.parse(body) : {}) as Record<string, unknown>;
          if (
            parsedBody &&
            typeof parsedBody === 'object' &&
            !Array.isArray(parsedBody) &&
            !parsedBody.invitation_token
          ) {
            parsedBody.invitation_token = inviteCookie.token;
            body = JSON.stringify(parsedBody);
            usedZaloInviteCookie = true;
          }
        } catch {
          // ignore non-JSON body
        }
      }
    }

    const response = await fetch(`${apiBase}/${path}${upstreamSearch}`, {
      method,
      cache: 'no-store',
      signal: controller.signal,
      headers: {
        Authorization: `Bearer ${bearerToken}`,
        ...(idem ? { 'Idempotency-Key': idem } : {}),
        ...(stepUpToken
          ? { 'X-Step-Up-Token': stepUpToken, 'X-LabOps-Step-Up-Token': stepUpToken }
          : {}),
        ...(body ? { 'Content-Type': 'application/json' } : {})
      },
      ...(body ? { body } : {})
    });
    const forwardHeaders = new Headers({
      'Content-Type': response.headers.get('Content-Type') || 'application/json',
      'Cache-Control': 'no-store, no-cache, must-revalidate'
    });
    const contentDisp = response.headers.get('Content-Disposition');
    if (contentDisp) {
      forwardHeaders.set('Content-Disposition', contentDisp);
    }
    if (response.ok && usedZaloInviteCookie) {
      const secureFlag = shouldUseSecureCookie(request) ? '; Secure' : '';
      forwardHeaders.append(
        'Set-Cookie',
        `labops_zalo_invite=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax${secureFlag}`
      );
    }
    return new Response(response.body, {
      status: response.status,
      headers: forwardHeaders
    });
  } catch (error) {
    const portMatch = rawBackend.match(/:(\d+)(?:\/|$)/);
    const backendPort = portMatch ? portMatch[1] : '8000';
    const isAbort = error instanceof Error && error.name === 'AbortError';
    return NextResponse.json(
      {
        detail: isAbort
          ? `Backend LabOps (cổng ${backendPort}) phản hồi quá thời gian (30s)`
          : `Backend LabOps (cổng ${backendPort}) hiện không phản hồi`
      },
      { status: isAbort ? 504 : 502 }
    );
  } finally {
    clearTimeout(timeoutTimer);
  }
}
