import { auth, currentUser } from '@clerk/nextjs/server';
import { NextResponse } from 'next/server';
import { isDemoModeAllowed, hasRealClerkKeys, getLocalSession } from '@/lib/auth-guard';

export const dynamic = 'force-dynamic';

export interface UserSessionData {
  authenticated: boolean;
  userId: string | null;
  username: string;
  fullName: string;
  email: string;
  imageUrl: string;
  role: 'ADMIN' | 'RESEARCHER' | null;
  memberCategory?: 'ADMIN' | 'STUDENT' | 'LECTURER' | null;
  permissions: string[];
  isDemo: boolean;
}

export async function GET(request: Request) {
  try {
    const localSession = await getLocalSession();
    if (localSession) {
      let fullName = localSession.role === 'ADMIN' ? 'Quản trị viên LabOps' : localSession.username;
      let email = '';
      let memberCategory: UserSessionData['memberCategory'] =
        localSession.role === 'ADMIN' ? 'ADMIN' : null;
      if (localSession.rawToken) {
        const rawBackend = (process.env.LABOPS_BACKEND_URL || 'http://127.0.0.1:8000').replace(
          /\/$/,
          ''
        );
        try {
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), 2000);
          const meRes = await fetch(`${rawBackend}/api/v1/auth/me`, {
            headers: { Authorization: `Bearer ${localSession.rawToken}` },
            cache: 'no-store',
            signal: controller.signal
          }).finally(() => clearTimeout(timer));
          if (meRes.ok) {
            const me = (await meRes.json()) as {
              full_name?: string;
              email?: string;
              member_category?: string;
            };
            if (localSession.role !== 'ADMIN' && me.full_name) {
              fullName = me.full_name;
            }
            if (me.email) {
              email = me.email;
            }
            if (localSession.role !== 'ADMIN') {
              if (me.member_category === 'LECTURER' || me.member_category === 'STUDENT') {
                memberCategory = me.member_category;
              }
            }
          }
        } catch {
          // Graceful fallback if backend is temporarily unreachable
        }
      }
      return NextResponse.json<UserSessionData>({
        authenticated: true,
        userId: localSession.username,
        username: localSession.username,
        fullName,
        email,
        imageUrl: '',
        role: localSession.role,
        memberCategory,
        permissions:
          localSession.role === 'ADMIN' ? ['all'] : ['researcher:read', 'researcher:write'],
        isDemo: false
      });
    }
    const isDemo = isDemoModeAllowed();

    // In demo mode without real Clerk keys
    if (isDemo && !hasRealClerkKeys()) {
      const url = new URL(request.url);
      const previewRole = url.searchParams.get('previewRole');
      const role = (previewRole === 'RESEARCHER' ? 'RESEARCHER' : 'ADMIN') as
        | 'ADMIN'
        | 'RESEARCHER';
      return NextResponse.json<UserSessionData>({
        authenticated: true,
        userId: 'demo_admin_user',
        username: role === 'ADMIN' ? 'admin' : 'researcher_demo',
        fullName: role === 'ADMIN' ? 'Quản trị viên LabOps' : 'Nghiên cứu viên (Demo)',
        email: role === 'ADMIN' ? 'admin@labops.local' : 'researcher@labops.local',
        imageUrl: '',
        role,
        memberCategory: role === 'ADMIN' ? 'ADMIN' : 'LECTURER',
        permissions: role === 'ADMIN' ? ['all'] : ['researcher:read', 'researcher:write'],
        isDemo: true
      });
    }

    const session = await auth();
    const { userId, orgId, has, sessionClaims } = session;

    if (!userId) {
      return NextResponse.json<UserSessionData>(
        {
          authenticated: false,
          userId: null,
          username: '',
          fullName: '',
          email: '',
          imageUrl: '',
          role: null,
          permissions: [],
          isDemo: false
        },
        { status: 401 }
      );
    }

    const metadataRole = String(
      (sessionClaims?.metadata as { role?: string } | undefined)?.role ||
        (sessionClaims?.publicMetadata as { role?: string } | undefined)?.role ||
        ''
    ).toUpperCase();

    // Default-deny: Mặc định RESEARCHER, chỉ nâng quyền ADMIN khi có xác thực org:admin hoặc metadata ADMIN
    let role: 'ADMIN' | 'RESEARCHER' = 'RESEARCHER';
    if (metadataRole === 'ADMIN') {
      role = 'ADMIN';
    } else if (orgId && typeof has === 'function' && has({ role: 'org:admin' })) {
      role = 'ADMIN';
    }

    let fullName = '';
    let email = '';
    let imageUrl = '';
    let username = (sessionClaims?.username as string | undefined) || '';

    try {
      const user = await currentUser();
      if (user) {
        fullName = user.fullName || `${user.firstName || ''} ${user.lastName || ''}`.trim();
        email =
          user.primaryEmailAddress?.emailAddress || user.emailAddresses?.[0]?.emailAddress || '';
        imageUrl = user.imageUrl || '';
        if (!username) username = user.username || email.split('@')[0] || userId;
      }
    } catch {
      // currentUser may fail if Clerk service is slow, fallback to sessionClaims
    }

    if (!username) {
      username = (sessionClaims?.email as string | undefined)?.split('@')[0] || userId;
    }

    return NextResponse.json<UserSessionData>({
      authenticated: true,
      userId,
      username,
      fullName: fullName || `@${username}`,
      email,
      imageUrl,
      role,
      memberCategory: role === 'ADMIN' ? 'ADMIN' : null,
      permissions: role === 'ADMIN' ? ['all'] : ['researcher:read', 'researcher:write'],
      isDemo: false
    });
  } catch (err: unknown) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    return NextResponse.json(
      { authenticated: false, role: null, error: errorMsg },
      { status: 500 }
    );
  }
}
