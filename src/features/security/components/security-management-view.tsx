'use client';

import React, { useMemo, useState, useTransition } from 'react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
  DialogFooter
} from '@/components/ui/dialog';
import { Icons } from '@/components/icons';
import { toast } from 'sonner';
import { labopsCall } from '@/features/labops/api';
import { useRepositoryRequestsQuery } from '@/features/labops/queries';
import {
  getCloneStatusMeta,
  getPostCloneReviewMeta,
  resolveCloneStatus,
  resolvePostCloneReviewStatus
} from '@/features/security/utils/repo-status';
import { RepositoryGuardRequest } from '@/types/labops';

function CloneStatusBadge({ req }: { req: RepositoryGuardRequest }) {
  const meta = getCloneStatusMeta(resolveCloneStatus(req));
  return (
    <Badge variant='outline' className={`${meta.className} text-xs font-mono font-semibold`}>
      {meta.label}
    </Badge>
  );
}

function PostCloneReviewBadge({ req }: { req: RepositoryGuardRequest }) {
  const meta = getPostCloneReviewMeta(resolvePostCloneReviewStatus(req));
  return (
    <Badge variant='outline' className={`${meta.className} text-xs font-mono font-semibold`}>
      {meta.label}
    </Badge>
  );
}

export function SecurityManagementView() {
  const [isPending, startTransition] = useTransition();

  const requestsQuery = useRepositoryRequestsQuery({ intervalMs: 15_000 });
  const requests = useMemo(() => requestsQuery.data ?? [], [requestsQuery.data]);
  const loading = requestsQuery.isFetching;
  const fetchRequests = () => requestsQuery.refetch();

  // Modals
  const [submitDialogOpen, setSubmitDialogOpen] = useState(false);
  const [selectedReq, setSelectedReq] = useState<RepositoryGuardRequest | null>(null);
  const [decisionModalOpen, setDecisionModalOpen] = useState(false);
  const [decisionType, setDecisionType] = useState<'APPROVED' | 'REJECTED'>('APPROVED');
  const [decisionReason, setDecisionReason] = useState('');
  const [rescanningId, setRescanningId] = useState<string | null>(null);

  // Form submit state
  const [repoUrl, setRepoUrl] = useState('');
  const [ref, setRef] = useState('HEAD');

  // KPIs
  const clonedCount = requests.filter((r) => resolveCloneStatus(r) === 'CLONED').length;
  const reviewRequiredCount = requests.filter(
    (r) => resolvePostCloneReviewStatus(r) === 'REVIEW_REQUIRED'
  ).length;
  const rejectedCount = requests.filter(
    (r) => resolvePostCloneReviewStatus(r) === 'REJECTED' || resolveCloneStatus(r) === 'BLOCKED'
  ).length;
  const failedCount = requests.filter(
    (r) => resolvePostCloneReviewStatus(r) === 'SCAN_FAILED' || resolveCloneStatus(r) === 'FAILED'
  ).length;
  const cacheHitCount = requests.filter((r) => r.cache_hit).length;

  const handleRescan = async (reqId: string) => {
    setRescanningId(reqId);
    try {
      const res = await labopsCall(`repositories/requests/${reqId}/rescan`, { method: 'POST' });
      if (!res.ok) {
        toast.error('Không thể quét lại hậu kiểm', { description: res.error });
        return;
      }
      toast.success('Đã gửi yêu cầu quét lại hậu kiểm');
      void fetchRequests();
    } finally {
      setRescanningId(null);
    }
  };

  const handleSubmit = (e: React.SyntheticEvent) => {
    e.preventDefault();
    if (!repoUrl) return;

    startTransition(async () => {
      const res = await labopsCall<RepositoryGuardRequest>('repositories/requests', {
        method: 'POST',
        body: { repo_url: repoUrl, ref: ref || 'HEAD' }
      });

      if (!res.ok) {
        toast.error('Không thể gửi yêu cầu', { description: res.error });
        return;
      }

      toast.success('Đã tiếp nhận yêu cầu kiểm duyệt an toàn', {
        description: `Mã yêu cầu: ${res.data?.id}. Hệ thống đang tải về quarantine và quét tĩnh.`
      });
      setSubmitDialogOpen(false);
      setRepoUrl('');
      setRef('HEAD');
      void fetchRequests();
    });
  };

  const handleDecisionSubmit = () => {
    if (!selectedReq) return;
    if (!decisionReason.trim()) {
      toast.error('Vui lòng nhập lý do phê duyệt hoặc từ chối');
      return;
    }

    startTransition(async () => {
      const res = await labopsCall(`repositories/requests/${selectedReq.id}/decision`, {
        method: 'POST',
        body: { decision: decisionType, reason: decisionReason }
      });

      if (!res.ok) {
        toast.error('Không thể lưu quyết định quản trị', { description: res.error });
        return;
      }

      toast.success(
        `Đã ghi nhận quyết định ${decisionType === 'APPROVED' ? 'PHÊ DUYỆT' : 'TỪ CHỐI'} cho ${selectedReq.repo_name}`
      );
      setDecisionModalOpen(false);
      setDecisionReason('');
      void fetchRequests();
    });
  };

  return (
    <div className='flex flex-col gap-5'>
      {/* KPI Stats */}
      <div className='grid grid-cols-2 sm:grid-cols-5 gap-3'>
        <Card className='p-3.5 bg-card border shadow-xs'>
          <span className='text-xs text-muted-foreground font-medium'>
            Clone thành công (Cloned)
          </span>
          <div className='text-xl font-bold mt-0.5 text-emerald-600 dark:text-emerald-400 flex items-center gap-1.5'>
            <Icons.check className='size-5' />
            {clonedCount}
          </div>
          <span className='text-xs text-muted-foreground'>
            Cho phép tiếp tục làm việc / hậu kiểm
          </span>
        </Card>

        <Card className='p-3.5 bg-card border shadow-xs'>
          <span className='text-xs text-muted-foreground font-medium'>
            Chờ Admin duyệt (Review)
          </span>
          <div className='text-xl font-bold mt-0.5 text-amber-600 dark:text-amber-400 flex items-center gap-1.5'>
            <Icons.warning className='size-5' />
            {reviewRequiredCount}
          </div>
          <span className='text-xs text-muted-foreground'>
            Có cảnh báo CVE, Secrets hoặc Misconfig
          </span>
        </Card>

        <Card className='p-3.5 bg-card border shadow-xs'>
          <span className='text-xs text-muted-foreground font-medium'>Từ chối (Rejected)</span>
          <div className='text-xl font-bold mt-0.5 text-rose-600 dark:text-rose-400 flex items-center gap-1.5'>
            <Icons.close className='size-5' />
            {rejectedCount}
          </div>
          <span className='text-xs text-muted-foreground'>
            Admin từ chối hoặc vi phạm chính sách
          </span>
        </Card>

        <Card className='p-3.5 bg-card border shadow-xs'>
          <span className='text-xs text-muted-foreground font-medium'>Lỗi / Thất bại</span>
          <div className='text-xl font-bold mt-0.5 text-red-600 dark:text-red-400 flex items-center gap-1.5'>
            <Icons.alertCircle className='size-5' />
            {failedCount}
          </div>
          <span className='text-xs text-muted-foreground'>Fail-closed an toàn</span>
        </Card>

        <Card className='p-3.5 bg-card border shadow-xs'>
          <span className='text-xs text-muted-foreground font-medium'>Cache Hit</span>
          <div className='text-xl font-bold mt-0.5 text-blue-600 dark:text-blue-400 flex items-center gap-1.5'>
            <Icons.database className='size-5' />
            {cacheHitCount} lượt
          </div>
          <span className='text-xs text-muted-foreground'>Tái sử dụng kết quả xác minh</span>
        </Card>
      </div>

      {/* Visual Workflow Steps */}
      <Card className='border bg-card p-4 shadow-xs'>
        <div className='flex flex-col gap-2'>
          <div className='flex items-center justify-between'>
            <h4 className='text-sm font-bold tracking-tight'>
              Cổng Kiểm duyệt Mã nguồn Tự động (Repository Security Gateway)
            </h4>
            <div className='flex items-center gap-1.5'>
              <Badge
                variant='outline'
                className='text-xs font-mono bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30'
              >
                CHẾ ĐỘ GIÁM SÁT (AUDIT-ONLY)
              </Badge>
              <Badge variant='outline' className='text-xs font-mono'>
                REPO GUARD
              </Badge>
            </div>
          </div>
          <div className='grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2 pt-1 text-center text-xs'>
            {[
              { step: '1. Gửi Repo & Ref', desc: 'Xác minh HTTPS URL' },
              { step: '2. Pin Commit SHA', desc: 'Chống TOCTOU Attack' },
              { step: '3. Quarantine Download', desc: 'Cô lập No-Exec, Quota' },
              { step: '4. Trivy & Scorecard', desc: 'Quét CVE, Secrets, SAST' },
              { step: '5. Auto-Policy Engine', desc: 'Tự duyệt hoặc báo Admin' },
              { step: '6. Verified Delivery', desc: 'Phân phối vào Workspace' }
            ].map((s) => (
              <div
                key={s.step}
                className='p-2 rounded-lg border bg-muted/20 flex flex-col items-center justify-center'
              >
                <span className='font-bold text-xs text-foreground'>{s.step}</span>
                <span className='text-xs text-muted-foreground'>{s.desc}</span>
              </div>
            ))}
          </div>
        </div>
      </Card>

      {/* Requests Table */}
      <Card className='border bg-card shadow-xs'>
        <CardHeader className='pb-3 pt-4 border-b bg-muted/10'>
          <div className='flex items-center justify-between'>
            <div>
              <CardTitle className='text-base font-bold'>
                Yêu cầu Kiểm duyệt & Phân phối Kho mã
              </CardTitle>
              <CardDescription className='text-xs'>
                Kiểm soát luồng nạp mã nguồn vào Docker Workspace, phát hiện rủi ro cung ứng và ngăn
                chặn clone trực tiếp
              </CardDescription>
            </div>
            <div className='flex items-center gap-2'>
              <Button
                variant='outline'
                size='sm'
                onClick={() => void fetchRequests()}
                disabled={loading}
                className='h-8 text-xs gap-1.5'
              >
                <Icons.refresh className={`size-3.5 ${loading ? 'animate-spin' : ''}`} /> Làm mới
              </Button>
              <Button
                size='sm'
                onClick={() => setSubmitDialogOpen(true)}
                className='h-8 text-xs font-semibold gap-1.5 bg-primary'
              >
                <Icons.add className='size-3.5' /> Gửi Repo Kiểm duyệt
              </Button>
            </div>
          </div>
        </CardHeader>

        <CardContent className='p-0'>
          <div className='overflow-x-auto'>
            <table className='w-full text-left text-xs'>
              <thead>
                <tr className='border-b text-muted-foreground font-semibold bg-muted/20'>
                  <th className='py-2.5 px-2'>Mã yêu cầu &amp; Repository</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Commit</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Người gửi</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Phát hiện rủi ro</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Trạng thái Clone</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Hậu kiểm</th>
                  <th className='py-2.5 px-2 whitespace-nowrap'>Thời gian</th>
                  <th className='py-2.5 px-2 text-right whitespace-nowrap'>Hành động</th>
                </tr>
              </thead>
              <tbody className='divide-y divide-border/60'>
                {requests.length === 0 ? (
                  <tr>
                    <td colSpan={8} className='py-8 text-center text-muted-foreground'>
                      Chưa có yêu cầu kiểm duyệt kho mã nào. Bấm &quot;Gửi Repo Kiểm duyệt&quot;
                      hoặc sử dụng CLI <code className='font-mono'>gitaiot clone</code> trong
                      terminal.
                    </td>
                  </tr>
                ) : (
                  requests.map((r) => {
                    const misconfigCount = r.report?.misconfig_high_count || 0;
                    const findingsCount = r.report?.findings?.length || 0;
                    const secretsCount = r.report?.secrets_count || 0;
                    const critCount = r.report?.vulnerabilities?.critical || 0;
                    const highCount = r.report?.vulnerabilities?.high || 0;
                    const hasAnyRisk =
                      secretsCount > 0 ||
                      critCount > 0 ||
                      highCount > 0 ||
                      misconfigCount > 0 ||
                      findingsCount > 0 ||
                      r.report?.verdict === 'REVIEW_REQUIRED' ||
                      r.report?.verdict === 'BLOCKED';
                    const hasSpecificRiskBadges =
                      secretsCount > 0 || critCount > 0 || highCount > 0 || misconfigCount > 0;
                    return (
                      <tr key={r.id} className='hover:bg-muted/30 transition-colors'>
                        <td className='py-2.5 px-2 max-w-[200px]'>
                          <div className='font-bold font-mono text-foreground flex items-center gap-1.5 truncate'>
                            <Icons.github className='size-4 text-muted-foreground shrink-0' />
                            <span className='truncate' title={r.repo_name || r.canonical_repo}>
                              {r.repo_name || r.canonical_repo}
                            </span>
                          </div>
                          <div
                            className='text-xs text-muted-foreground font-mono mt-0.5 truncate'
                            title={r.canonical_repo}
                          >
                            {r.canonical_repo}
                          </div>
                        </td>

                        <td className='py-2.5 px-2 font-mono text-xs whitespace-nowrap'>
                          {r.commit_sha ? (
                            <span className='bg-muted px-1.5 py-0.5 rounded-sm'>
                              {r.commit_sha.slice(0, 8)}
                            </span>
                          ) : (
                            <span className='text-muted-foreground italic'>Đang phân giải...</span>
                          )}
                        </td>

                        <td className='py-2.5 px-2 font-mono text-xs whitespace-nowrap'>
                          @{r.submitted_by}
                        </td>

                        <td className='py-2.5 px-2'>
                          {r.report ? (
                            <div className='flex flex-wrap items-center gap-1 text-xs font-mono'>
                              {secretsCount > 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-rose-500/15 text-rose-700 dark:text-rose-400 border-rose-500/40 px-1 py-0'
                                >
                                  {secretsCount} Secret
                                </Badge>
                              )}
                              {critCount > 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30 px-1 py-0'
                                >
                                  {critCount} Crit
                                </Badge>
                              )}
                              {highCount > 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30 px-1 py-0'
                                >
                                  {highCount} High
                                </Badge>
                              )}
                              {misconfigCount > 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 px-1 py-0'
                                >
                                  {misconfigCount} Misconfig
                                </Badge>
                              )}
                              {!hasSpecificRiskBadges && findingsCount > 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 px-1 py-0'
                                >
                                  {findingsCount} Phát hiện
                                </Badge>
                              )}
                              {!hasAnyRisk && (
                                <Badge
                                  variant='outline'
                                  className='bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30 px-1 py-0'
                                >
                                  Sạch (Clean)
                                </Badge>
                              )}
                              {hasAnyRisk && !hasSpecificRiskBadges && findingsCount === 0 && (
                                <Badge
                                  variant='outline'
                                  className='bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 px-1 py-0'
                                >
                                  Cảnh báo chính sách
                                </Badge>
                              )}
                            </div>
                          ) : (
                            <span className='text-muted-foreground text-xs'>Chưa có dữ liệu</span>
                          )}
                        </td>

                        <td className='py-2.5 px-2 whitespace-nowrap'>
                          <CloneStatusBadge req={r} />
                        </td>

                        <td className='py-2.5 px-2 whitespace-nowrap'>
                          <PostCloneReviewBadge req={r} />
                        </td>

                        <td className='py-2.5 px-2 text-xs text-muted-foreground whitespace-nowrap'>
                          {r.submitted_at ? new Date(r.submitted_at).toLocaleTimeString() : '—'}
                        </td>

                        <td className='py-2.5 px-2 text-right whitespace-nowrap'>
                          <div className='flex flex-wrap items-center justify-end gap-1'>
                            <Button
                              size='sm'
                              variant='outline'
                              onClick={() => setSelectedReq(r)}
                              className='h-7 text-xs px-2'
                            >
                              Chi tiết
                            </Button>
                            {(resolvePostCloneReviewStatus(r) === 'SCAN_FAILED' ||
                              r.state === 'FAILED') && (
                              <Button
                                size='sm'
                                variant='outline'
                                disabled={rescanningId === r.id}
                                onClick={() => void handleRescan(r.id)}
                                className='h-7 text-xs px-2'
                              >
                                {rescanningId === r.id ? 'Đang quét...' : 'Quét lại'}
                              </Button>
                            )}
                            {(resolvePostCloneReviewStatus(r) === 'REVIEW_REQUIRED' ||
                              resolvePostCloneReviewStatus(r) === 'SCAN_FAILED' ||
                              r.state === 'FAILED') && (
                              <Button
                                size='sm'
                                onClick={() => {
                                  setSelectedReq(r);
                                  setDecisionType('APPROVED');
                                  setDecisionModalOpen(true);
                                }}
                                className='h-7 text-xs px-2 bg-emerald-600 hover:bg-emerald-700 text-white'
                                title='Phê duyệt repo này và không cảnh báo lại nữa'
                              >
                                Duyệt
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>

      {/* Detail Dialog */}
      {selectedReq && (
        <Dialog open={Boolean(selectedReq)} onOpenChange={() => setSelectedReq(null)}>
          <DialogContent className='sm:max-w-[620px] max-h-[85vh] overflow-y-auto'>
            <DialogHeader>
              <DialogTitle className='text-base font-bold flex items-center gap-2'>
                <Icons.shield className='size-5 text-primary' /> Chi tiết Kiểm duyệt Repository
              </DialogTitle>
              <DialogDescription className='text-xs'>
                Mã yêu cầu: <span className='font-mono text-foreground'>{selectedReq.id}</span>
              </DialogDescription>
            </DialogHeader>

            <div className='flex flex-col gap-3 py-2 text-xs'>
              <div className='grid grid-cols-2 gap-2 p-2.5 rounded-lg border bg-muted/20'>
                <div>
                  <span className='text-xs text-muted-foreground block'>Kho lưu trữ</span>
                  <span className='font-mono font-semibold'>{selectedReq.canonical_repo}</span>
                </div>
                <div>
                  <span className='text-xs text-muted-foreground block'>Commit SHA</span>
                  <span className='font-mono font-semibold truncate block'>
                    {selectedReq.commit_sha || 'N/A'}
                  </span>
                </div>
                <div>
                  <span className='text-xs text-muted-foreground block'>Người gửi</span>
                  <span className='font-mono'>@{selectedReq.submitted_by}</span>
                </div>
                <div>
                  <span className='text-xs text-muted-foreground block'>Trạng thái Clone</span>
                  <div className='mt-0.5'>
                    <CloneStatusBadge req={selectedReq} />
                  </div>
                </div>
                <div>
                  <span className='text-xs text-muted-foreground block'>Kiểm duyệt sau Clone</span>
                  <div className='mt-0.5'>
                    <PostCloneReviewBadge req={selectedReq} />
                  </div>
                </div>
              </div>

              {selectedReq.artifact_digest && (
                <div className='p-2 rounded-md bg-muted/30 border font-mono text-xs'>
                  <span className='text-muted-foreground block text-xs font-sans'>
                    Chữ ký SHA-256 Artifact Digest:
                  </span>
                  <span className='text-emerald-700 dark:text-emerald-400 break-all'>
                    {selectedReq.artifact_digest}
                  </span>
                </div>
              )}

              {selectedReq.report && (
                <div className='flex flex-col gap-2'>
                  <h5 className='font-semibold text-xs'>Lý do đánh giá chính sách bảo mật:</h5>
                  <ul className='list-disc pl-4 space-y-1 text-muted-foreground'>
                    {selectedReq.report.policy_reasons.map((reason, idx) => (
                      <li key={idx} className='text-xs'>
                        {reason}
                      </li>
                    ))}
                  </ul>

                  {selectedReq.report.findings && selectedReq.report.findings.length > 0 && (
                    <div className='mt-2'>
                      <h5 className='font-semibold text-xs mb-1.5'>
                        Phát hiện bảo mật chi tiết ({selectedReq.report.findings.length}):
                      </h5>
                      <div className='max-h-40 overflow-y-auto divide-y border rounded-md text-xs'>
                        {selectedReq.report.findings.map((f, i) => (
                          <div key={i} className='p-2 flex flex-col gap-0.5 bg-card'>
                            <div className='flex items-center justify-between'>
                              <span className='font-mono font-semibold text-foreground'>
                                {f.id}
                              </span>
                              <Badge
                                variant='outline'
                                className={
                                  f.severity === 'CRITICAL'
                                    ? 'bg-rose-500/10 text-rose-600 border-rose-500/30'
                                    : 'bg-amber-500/10 text-amber-600 border-amber-500/30'
                                }
                              >
                                {f.severity}
                              </Badge>
                            </div>
                            <span className='text-muted-foreground'>{f.title}</span>
                            <span className='text-xs font-mono text-muted-foreground truncate'>
                              Tệp: {f.target_file}
                            </span>
                            {f.masked_value && (
                              <span className='text-xs font-mono text-rose-600 dark:text-rose-400'>
                                Giá trị: {f.masked_value}
                              </span>
                            )}
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                </div>
              )}

              {selectedReq.decision && (
                <div className='p-2.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300 text-xs flex flex-col gap-1'>
                  <span className='font-semibold'>
                    Quyết định Admin ({selectedReq.decision.verdict}) — miễn trừ cảnh báo lặp lại:
                  </span>
                  <span>
                    Người duyệt:{' '}
                    <strong className='font-mono'>@{selectedReq.decision.reviewer}</strong> •{' '}
                    {selectedReq.decision.reviewed_at
                      ? new Date(selectedReq.decision.reviewed_at).toLocaleString('vi-VN')
                      : ''}
                  </span>
                  {selectedReq.decision.reason && <span>Lý do: {selectedReq.decision.reason}</span>}
                </div>
              )}

              {selectedReq.error && (
                <div className='p-2.5 rounded-lg border border-red-500/30 bg-red-500/10 text-red-700 dark:text-red-400 text-xs'>
                  <span className='font-semibold block'>Lỗi:</span>
                  {selectedReq.error}
                </div>
              )}
            </div>

            <DialogFooter className='gap-2 sm:gap-0'>
              {(resolvePostCloneReviewStatus(selectedReq) === 'REVIEW_REQUIRED' ||
                resolvePostCloneReviewStatus(selectedReq) === 'SCAN_FAILED' ||
                selectedReq.state === 'FAILED') && (
                <div className='flex items-center gap-2 mr-auto'>
                  <Button
                    size='sm'
                    onClick={() => {
                      setDecisionType('APPROVED');
                      setDecisionModalOpen(true);
                    }}
                    className='bg-emerald-600 hover:bg-emerald-700 text-white text-xs'
                  >
                    Duyệt (Không cảnh báo lại)
                  </Button>
                  <Button
                    size='sm'
                    variant='destructive'
                    onClick={() => {
                      setDecisionType('REJECTED');
                      setDecisionModalOpen(true);
                    }}
                    className='text-xs'
                  >
                    Từ chối
                  </Button>
                </div>
              )}
              <Button
                variant='outline'
                size='sm'
                onClick={() => setSelectedReq(null)}
                className='text-xs'
              >
                Đóng
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}

      {/* Admin Decision Reason Modal */}
      <Dialog open={decisionModalOpen} onOpenChange={setDecisionModalOpen}>
        <DialogContent className='sm:max-w-[420px]'>
          <DialogHeader>
            <DialogTitle className='text-base font-bold'>
              {decisionType === 'APPROVED' ? 'Phê duyệt Ngoại lệ' : 'Từ chối Kho mã'}
            </DialogTitle>
            <DialogDescription className='text-xs'>
              Quyết định này sẽ được ghi nhận vào nhật ký kiểm toán bất biến (Audit Log).
            </DialogDescription>
          </DialogHeader>

          <div className='space-y-2 py-3'>
            <Label className='text-xs font-semibold'>Lý do quyết định của Quản trị viên</Label>
            <Textarea
              value={decisionReason}
              onChange={(e) => setDecisionReason(e.target.value)}
              placeholder='Ví dụ: Đã kiểm tra phát hiện CVE và xác nhận không ảnh hưởng môi trường container LabOps...'
              className='text-xs min-h-[90px]'
              required
            />
          </div>

          <DialogFooter className='gap-2 sm:gap-0'>
            <Button
              variant='outline'
              size='sm'
              onClick={() => setDecisionModalOpen(false)}
              className='text-xs'
            >
              Hủy
            </Button>
            <Button
              size='sm'
              onClick={handleDecisionSubmit}
              disabled={isPending}
              className={`text-xs ${decisionType === 'APPROVED' ? 'bg-emerald-600 hover:bg-emerald-700' : 'bg-destructive'}`}
            >
              {isPending ? 'Đang lưu...' : 'Xác nhận Quyết định'}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Submit Repo Dialog */}
      <Dialog open={submitDialogOpen} onOpenChange={setSubmitDialogOpen}>
        <DialogContent className='sm:max-w-[460px]'>
          <form onSubmit={handleSubmit}>
            <DialogHeader>
              <div className='flex items-center gap-2'>
                <div className='flex size-8 items-center justify-center rounded-lg bg-primary/10 text-primary'>
                  <Icons.shield className='size-5' />
                </div>
                <div>
                  <DialogTitle className='text-base font-bold'>
                    Gửi Repository vào Security Gateway
                  </DialogTitle>
                  <DialogDescription className='text-xs'>
                    Tự động cách ly, quét tĩnh Trivy và áp dụng chính sách kiểm duyệt
                  </DialogDescription>
                </div>
              </div>
            </DialogHeader>

            <div className='grid gap-3.5 py-4 text-xs'>
              <div className='space-y-1.5'>
                <Label className='text-xs font-semibold'>URL GitHub Repository (HTTPS)</Label>
                <Input
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  placeholder='https://github.com/organization/repository'
                  className='h-8 text-xs font-mono'
                  required
                />
              </div>

              <div className='space-y-1.5'>
                <Label className='text-xs font-semibold'>Nhánh, Tag hoặc Commit SHA</Label>
                <Input
                  value={ref}
                  onChange={(e) => setRef(e.target.value)}
                  placeholder='main, v1.0.0 hoặc commit SHA'
                  className='h-8 text-xs font-mono'
                />
              </div>

              <div className='p-2.5 rounded-lg border bg-muted/20 text-xs text-muted-foreground'>
                Hệ thống sẽ tải snapshot về vùng Quarantine cô lập (No-Exec, giới hạn 500MB), phân
                tích tĩnh các lỗ hổng CVE và phát hiện rò rỉ khóa bí mật. Nếu đạt chính sách an
                ninh, mã nguồn sẽ được tự động phân phối vào workspace.
              </div>
            </div>

            <DialogFooter className='gap-2 sm:gap-0'>
              <Button
                type='button'
                variant='outline'
                size='sm'
                onClick={() => setSubmitDialogOpen(false)}
                className='text-xs'
              >
                Hủy
              </Button>
              <Button
                type='submit'
                size='sm'
                disabled={isPending}
                className='text-xs font-semibold bg-primary'
              >
                {isPending ? 'Đang gửi...' : 'Bắt đầu kiểm duyệt'}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </div>
  );
}
