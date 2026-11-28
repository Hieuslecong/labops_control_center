/* oxlint-disable react/set-state-in-effect */
'use client';

import React, { useState, useEffect } from 'react';
import { Card, CardHeader, CardTitle, CardDescription, CardContent } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Icons } from '@/components/icons';
import { formatIctTime } from '@/features/jobs/api/service';
import { useLabOpsStore } from '@/features/labops/store';

export function AuditLogsView() {
  const auditLogs = useLabOpsStore((state) => state.auditLogs);
  const fetchAuditLogs = useLabOpsStore((state) => state.fetchAuditLogs);

  useEffect(() => {
    void fetchAuditLogs();
  }, [fetchAuditLogs]);

  const [searchTerm, setSearchTerm] = useState('');
  const [resultFilter, setResultFilter] = useState<string>('all');
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [currentPage, setCurrentPage] = useState(1);
  const pageSize = 25;

  const filteredLogs = auditLogs.filter((log) => {
    const q = searchTerm.trim().toLowerCase();
    const matchesSearch =
      !q ||
      log.actor.toLowerCase().includes(q) ||
      log.action.toLowerCase().includes(q) ||
      log.targetId.toLowerCase().includes(q) ||
      log.details.toLowerCase().includes(q) ||
      log.correlationId.toLowerCase().includes(q);
    const matchesResult = resultFilter === 'all' || log.result === resultFilter;
    const matchesType = typeFilter === 'all' || log.targetType === typeFilter;
    return matchesSearch && matchesResult && matchesType;
  });

  const totalPages = Math.max(1, Math.ceil(filteredLogs.length / pageSize));
  const safePage = Math.min(currentPage, totalPages);
  const pageStart = (safePage - 1) * pageSize;
  const paginatedLogs = filteredLogs.slice(pageStart, pageStart + pageSize);

  const handleExportCsv = () => {
    const csvContent =
      'data:text/csv;charset=utf-8,' +
      'ID,Timestamp,Actor,Action,TargetType,TargetId,Result,CorrelationID,Details\n' +
      auditLogs
        .map(
          (l) =>
            `"${l.id}","${l.timestamp}","${l.actor}","${l.action}","${l.targetType}","${l.targetId}","${l.result}","${l.correlationId}","${l.details}"`
        )
        .join('\n');

    const encodedUri = encodeURI(csvContent);
    const link = document.createElement('a');
    link.setAttribute('href', encodedUri);
    link.setAttribute('download', `labops_audit_logs_${new Date().toISOString().slice(0, 10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div className='flex flex-col gap-4'>
      {/* KPI Stats on Audits */}
      <div className='grid grid-cols-2 sm:grid-cols-4 gap-3'>
        <Card className='p-3.5 bg-card'>
          <span className='text-xs text-muted-foreground font-medium'>Tổng số thao tác đã ghi</span>
          <div className='text-xl font-bold mt-0.5 text-foreground flex items-center gap-1.5'>
            <Icons.audit className='size-5 text-primary' />
            {auditLogs.length} bản ghi
          </div>
          <span className='text-xs text-muted-foreground'>Nhật ký bất biến (Immutable Audit)</span>
        </Card>

        <Card className='p-3.5 bg-card'>
          <span className='text-xs text-muted-foreground font-medium'>Thao tác thành công</span>
          <div className='text-xl font-bold mt-0.5 text-emerald-600 dark:text-emerald-400'>
            {auditLogs.filter((l) => l.result === 'SUCCESS').length}
          </div>
          <span className='text-xs text-muted-foreground'>Thực thi chuẩn xác</span>
        </Card>

        <Card className='p-3.5 bg-card'>
          <span className='text-xs text-muted-foreground font-medium'>Cảnh báo & Can thiệp</span>
          <div className='text-xl font-bold mt-0.5 text-amber-600 dark:text-amber-400'>
            {auditLogs.filter((l) => l.result === 'WARNING').length}
          </div>
          <span className='text-xs text-muted-foreground'>Cách ly Sandbox & Tạm khóa</span>
        </Card>

        <Card className='p-3.5 bg-card'>
          <span className='text-xs text-muted-foreground font-medium'>Thất bại / Bị từ chối</span>
          <div className='text-xl font-bold mt-0.5 text-rose-600 dark:text-rose-400'>
            {auditLogs.filter((l) => l.result === 'FAILED' || l.result === 'DENIED').length}
          </div>
          <span className='text-xs text-muted-foreground'>Bị từ chối bởi chính sách</span>
        </Card>
      </div>

      {/* Filter and Search Bar */}
      <div className='flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 p-3 rounded-lg border bg-card'>
        <div className='relative flex-1 max-w-md'>
          <Icons.search className='absolute left-2.5 top-2.5 size-4 text-muted-foreground' />
          <Input
            id='audit-search-input'
            name='auditSearch'
            aria-label='Tìm kiếm nhật ký kiểm toán'
            value={searchTerm}
            onChange={(e) => {
              setSearchTerm(e.target.value);
              setCurrentPage(1);
            }}
            placeholder='Tìm thao tác, người dùng, Tx ID...'
            className='pl-8 h-9 text-xs'
          />
        </div>

        <div className='flex items-center gap-2 flex-wrap'>
          <select
            id='audit-result-filter'
            name='resultFilter'
            aria-label='Lọc theo kết quả'
            value={resultFilter}
            onChange={(e) => {
              setResultFilter(e.target.value);
              setCurrentPage(1);
            }}
            className='h-9 rounded-md border border-input bg-background px-2.5 text-xs font-medium'
          >
            <option value='all'>Tất cả kết quả</option>
            <option value='SUCCESS'>Thành công (SUCCESS)</option>
            <option value='WARNING'>Cảnh báo (WARNING)</option>
            <option value='DENIED'>Từ chối (DENIED)</option>
            <option value='FAILED'>Thất bại (FAILED)</option>
          </select>

          <select
            id='audit-type-filter'
            name='typeFilter'
            aria-label='Lọc theo loại đối tượng'
            value={typeFilter}
            onChange={(e) => {
              setTypeFilter(e.target.value);
              setCurrentPage(1);
            }}
            className='h-9 rounded-md border border-input bg-background px-2.5 text-xs font-medium'
          >
            <option value='all'>Tất cả loại đối tượng</option>
            <option value='V5_ACTION_UNIT'>Phê duyệt AI V5</option>
            <option value='AI_ASSISTANT'>AI Assistant</option>
            <option value='AI_TASK'>Tác vụ AI</option>
            <option value='AI_WATCH'>Watch Rule AI</option>
            <option value='KNOWLEDGE_BASE'>Knowledge Base</option>
            <option value='SESSION'>Phiên đăng nhập</option>
            <option value='GPU'>GPU Allocation</option>
            <option value='WORKSPACE'>Incus Workspace</option>
            <option value='MEMBER'>Tài khoản Thành viên</option>
            <option value='SECURITY_SCAN'>An ninh / Quét mã</option>
          </select>

          <Button
            size='sm'
            variant='outline'
            onClick={handleExportCsv}
            className='h-9 text-xs font-semibold gap-1.5'
          >
            <Icons.download className='size-3.5' /> Xuất CSV
          </Button>
        </div>
      </div>

      {/* Table */}
      <Card className='border bg-card'>
        <CardHeader className='pb-2 pt-4'>
          <CardTitle className='text-sm font-bold'>Nhật ký Kiểm toán Toàn hệ thống</CardTitle>
          <CardDescription className='text-xs'>
            Ghi nhận toàn bộ thao tác đặc quyền quản trị, cấp phát tài nguyên, thay đổi hạn ngạch và
            quyết định an ninh
          </CardDescription>
        </CardHeader>
        <CardContent className='p-0'>
          <div className='overflow-x-auto'>
            <table className='w-full table-fixed text-left text-xs'>
              <thead>
                <tr className='border-b text-muted-foreground font-semibold bg-muted/20'>
                  <th className='w-[13%] py-2.5 px-2'>Thời gian (UTC+7)</th>
                  <th className='w-[10%] py-2.5 px-2'>Người thực hiện</th>
                  <th className='w-[16%] py-2.5 px-2'>Hành động</th>
                  <th className='w-[17%] py-2.5 px-2'>Đối tượng</th>
                  <th className='w-[10%] py-2.5 px-2'>Tx ID</th>
                  <th className='w-[23%] py-2.5 px-2'>Chi tiết thao tác</th>
                  <th className='w-[11%] py-2.5 px-2 text-right whitespace-nowrap'>Kết quả</th>
                </tr>
              </thead>
              <tbody className='divide-y divide-border/60'>
                {paginatedLogs.length === 0 ? (
                  <tr>
                    <td colSpan={7} className='py-8 text-center text-muted-foreground'>
                      Không tìm thấy bản ghi kiểm toán phù hợp.
                    </td>
                  </tr>
                ) : (
                  paginatedLogs.map((log) => (
                    <tr key={log.id} className='hover:bg-muted/30 transition-colors'>
                      <td
                        className='py-2.5 px-2 font-mono text-xs text-muted-foreground truncate'
                        title={log.timestamp}
                      >
                        {formatIctTime(log.timestamp)}
                      </td>

                      <td
                        className='py-2.5 px-2 font-semibold text-foreground truncate'
                        title={log.actor}
                      >
                        {log.actor}
                      </td>

                      <td className='py-2.5 px-2 truncate' title={log.action}>
                        <span className='font-medium text-foreground'>{log.action}</span>
                      </td>

                      <td className='py-2.5 px-2 min-w-0' aria-label='Đối tượng'>
                        <Badge
                          variant='outline'
                          className='font-mono text-xs max-w-full justify-start'
                          title={`${log.targetType}: ${log.targetId}`}
                        >
                          <span className='truncate'>
                            {log.targetType}: {log.targetId}
                          </span>
                        </Badge>
                      </td>

                      <td
                        className='py-2.5 px-2 font-mono text-xs text-muted-foreground truncate'
                        title={log.correlationId}
                      >
                        {log.correlationId}
                      </td>

                      <td className='py-2.5 px-2 min-w-0' title={log.details}>
                        <p className='text-xs text-muted-foreground line-clamp-2 break-words'>
                          {log.details}
                        </p>
                      </td>

                      <td className='py-2.5 px-2 text-right whitespace-nowrap'>
                        {log.result === 'SUCCESS' && (
                          <Badge
                            variant='outline'
                            className='bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30 text-xs font-mono'
                          >
                            SUCCESS
                          </Badge>
                        )}
                        {log.result === 'WARNING' && (
                          <Badge
                            variant='outline'
                            className='bg-amber-500/10 text-amber-700 dark:text-amber-400 border-amber-500/30 text-xs font-mono'
                          >
                            WARNING
                          </Badge>
                        )}
                        {log.result === 'DENIED' && (
                          <Badge
                            variant='outline'
                            className='bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30 text-xs font-mono'
                          >
                            DENIED
                          </Badge>
                        )}
                        {log.result === 'FAILED' && (
                          <Badge
                            variant='outline'
                            className='bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30 text-xs font-mono'
                          >
                            FAILED
                          </Badge>
                        )}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
          {filteredLogs.length > 0 && (
            <div className='flex flex-wrap items-center justify-between gap-2 border-t px-3 py-2.5 text-xs text-muted-foreground'>
              <span>
                Trang {safePage} / {totalPages} • Hiển thị {pageStart + 1}–
                {Math.min(pageStart + pageSize, filteredLogs.length)} / {filteredLogs.length} bản
                ghi
              </span>
              <div className='flex items-center gap-2'>
                <Button
                  type='button'
                  size='sm'
                  variant='outline'
                  className='h-7 text-xs'
                  disabled={safePage <= 1}
                  onClick={() => setCurrentPage((p) => Math.max(1, p - 1))}
                >
                  Trang trước
                </Button>
                <Button
                  type='button'
                  size='sm'
                  variant='outline'
                  className='h-7 text-xs'
                  disabled={safePage >= totalPages}
                  onClick={() => setCurrentPage((p) => Math.min(totalPages, p + 1))}
                >
                  Trang sau
                </Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
