import { cookies } from 'next/headers';
import { requireAdmin } from '@/lib/auth-guard';
import PageContainer from '@/components/layout/page-container';
import { AdminSshRequestReview } from '@/features/mram/components/admin-ssh-request-review';

export const metadata = {
  title: 'Chi tiết Phê duyệt SSH - LabOps Control Center'
};

interface PageProps {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ invite?: string }>;
}

export default async function AdminSshRequestReviewPage({ params, searchParams }: PageProps) {
  await requireAdmin();
  const { id } = await params;
  const { invite } = await searchParams;
  let inviteCookieVerified = false;
  try {
    const cookieStore = await cookies();
    const rawCookie = cookieStore.get('labops_zalo_invite')?.value;
    if (rawCookie) {
      const parsed = JSON.parse(rawCookie) as { requestId?: unknown; token?: unknown };
      inviteCookieVerified = Boolean(
        parsed?.requestId === id && typeof parsed?.token === 'string' && parsed.token
      );
    }
  } catch {
    inviteCookieVerified = false;
  }
  return (
    <PageContainer
      pageTitle={`Xem xét Yêu cầu SSH (${id})`}
      pageDescription='Điều chỉnh máy chủ, Storage Pool, CPU/RAM/GPU và xác thực Step-Up để phê duyệt cấp phát'
    >
      <AdminSshRequestReview
        requestId={id}
        inviteToken={invite}
        inviteCookieVerified={inviteCookieVerified}
      />
    </PageContainer>
  );
}
