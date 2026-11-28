'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Icons } from '@/components/icons';
import { labopsCall } from '@/features/labops/api';

interface LocalHostTelemetry {
  id: string;
  hostname?: string;
  display_name?: string;
  status?: string;
  freshness?: string;
  cpu_usage_percent?: number;
  ram_used_gb?: number;
  ram_total_gb?: number;
  disk_usage_percent?: number;
  collected_at?: string;
}

interface BeszelOverviewResponse {
  service: string;
  pinned_version: string;
  status: string;
  freshness: string;
  source: string;
  collected_at: string;
  message: string;
  systems: unknown[];
  alerts: unknown[];
  local_fallback_hosts: LocalHostTelemetry[];
}

interface ArcaneSummaryResponse {
  service: string;
  pinned_version: string;
  status: string;
  freshness: string;
  collected_at: string;
  source: string;
  message: string;
  environments: unknown[];
  containers: unknown[];
}

function statusBadgeStyle(status?: string): string {
  const up = String(status || '').toUpperCase();
  if (up === 'ONLINE' || up === 'FRESH' || up === 'HEALTHY') {
    return 'bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 border-emerald-500/30';
  }
  if (up === 'OFFLINE' || up === 'UNAVAILABLE') {
    return 'bg-rose-500/10 text-rose-700 dark:text-rose-400 border-rose-500/30';
  }
  return 'bg-amber-500/10 text-amber-700 dark:text-amber-300 border-amber-500/30';
}

async function fetchMonitoringOverview() {
  const [bRes, aRes] = await Promise.all([
    labopsCall<BeszelOverviewResponse>('v2/monitoring/beszel'),
    labopsCall<ArcaneSummaryResponse>('v2/containers/summary')
  ]);
  return { bRes, aRes };
}

export function MonitoringLivePanel() {
  const [beszel, setBeszel] = useState<BeszelOverviewResponse | null>(null);
  const [arcane, setArcane] = useState<ArcaneSummaryResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [hostFilter, setHostFilter] = useState<string>('ALL');

  const loadMonitoring = useCallback(async () => {
    setLoading(true);
    try {
      const { bRes, aRes } = await fetchMonitoringOverview();
      if (bRes.ok && bRes.data) setBeszel(bRes.data);
      if (aRes.ok && aRes.data) setArcane(aRes.data);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    let active = true;
    void fetchMonitoringOverview().then(
      ({ bRes, aRes }) => {
        if (!active) return;
        if (bRes.ok && bRes.data) setBeszel(bRes.data);
        if (aRes.ok && aRes.data) setArcane(aRes.data);
        setLoading(false);
      },
      () => {
        if (active) setLoading(false);
      }
    );
    return () => {
      active = false;
    };
  }, []);

  const hosts = beszel?.local_fallback_hosts ?? [];
  const filteredHosts = hostFilter === 'ALL' ? hosts : hosts.filter((h) => h.id === hostFilter);

  return (
    <div className='space-y-4'>
      <div className='flex flex-wrap items-center justify-between gap-2 rounded-lg border bg-card px-3 py-2.5 text-xs'>
        <div className='flex flex-wrap items-center gap-2'>
          <span className='font-semibold'>Phạm vi máy chủ:</span>
          <select
            aria-label='Lọc máy chủ giám sát'
            value={hostFilter}
            onChange={(e) => setHostFilter(e.target.value)}
            className='h-8 rounded-md border border-input bg-background px-2 text-xs'
          >
            <option value='ALL'>Tất cả máy chủ ({hosts.length})</option>
            {hosts.map((h) => (
              <option key={h.id} value={h.id}>
                {h.display_name || h.hostname || h.id}
              </option>
            ))}
          </select>
        </div>
        <Button
          type='button'
          size='sm'
          variant='outline'
          disabled={loading}
          onClick={() => void loadMonitoring()}
          className='h-8 text-xs gap-1.5'
        >
          <Icons.refresh className={`size-3.5 ${loading ? 'animate-spin' : ''}`} />
          Kiểm tra lại trực tiếp
        </Button>
      </div>

      <div className='grid gap-4 md:grid-cols-2'>
        <Card>
          <CardHeader>
            <div className='flex items-center justify-between gap-2'>
              <CardTitle className='text-sm font-bold'>Trạng thái Tích hợp Beszel Hub</CardTitle>
              <Badge
                variant='outline'
                className={`font-mono text-xs ${statusBadgeStyle(beszel?.status)}`}
              >
                {beszel ? `${beszel.status} • ${beszel.freshness}` : 'ĐANG TẢI...'}
              </Badge>
            </div>
            <CardDescription className='text-xs'>
              Phiên bản mục tiêu: {beszel?.pinned_version || 'Beszel v0.9.1'} • Giao thức REST API
              chính thức
            </CardDescription>
          </CardHeader>
          <CardContent className='text-xs space-y-2 text-muted-foreground'>
            <p>
              {beszel?.message ||
                'Khi Beszel Hub chưa được cấu hình, hệ thống không hiển thị biểu đồ lịch sử giả và chỉ đọc số liệu trực tiếp từ psutil / nvidia-smi.'}
            </p>
            <div className='font-mono text-xs flex flex-wrap gap-3 pt-1'>
              <span>Nguồn: {beszel?.source || 'beszel_api'}</span>
              <span>Cảnh báo Beszel: {beszel?.alerts?.length ?? 0}</span>
              {beszel?.collected_at && (
                <span>Cập nhật: {new Date(beszel.collected_at).toLocaleTimeString('vi-VN')}</span>
              )}
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <div className='flex items-center justify-between gap-2'>
              <CardTitle className='text-sm font-bold'>Trạng thái Tích hợp Arcane Docker</CardTitle>
              <Badge
                variant='outline'
                className={`font-mono text-xs ${statusBadgeStyle(arcane?.status)}`}
              >
                ADMIN ONLY • {arcane ? `${arcane.status}` : 'v1.1.0'}
              </Badge>
            </div>
            <CardDescription className='text-xs'>
              Quản trị container, image, volume và network dành riêng cho Quản trị viên (
              {arcane?.pinned_version || 'v1.1.0'})
            </CardDescription>
          </CardHeader>
          <CardContent className='text-xs space-y-2 text-muted-foreground'>
            <p>
              {arcane?.message ||
                'Nghiên cứu viên không bao giờ được cấp quyền truy cập Arcane hoặc Docker socket.'}
            </p>
            <div className='font-mono text-xs flex flex-wrap gap-3 pt-1'>
              <span>Môi trường: {arcane?.environments?.length ?? 0}</span>
              <span>Containers: {arcane?.containers?.length ?? 0}</span>
              <span>Độ tươi: {arcane?.freshness || 'UNKNOWN'}</span>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className='pb-2'>
          <CardTitle className='text-sm font-bold'>
            Độ tươi Telemetry Cục bộ theo Máy chủ (psutil &amp; Node Agent)
          </CardTitle>
          <CardDescription className='text-xs'>
            Phản hồi trực tiếp từ endpoint quản trị theo thời gian thực
          </CardDescription>
        </CardHeader>
        <CardContent className='p-0'>
          <div className='overflow-x-auto'>
            <table className='w-full text-left text-xs'>
              <thead>
                <tr className='border-b text-muted-foreground font-semibold bg-muted/20'>
                  <th className='py-2.5 px-3'>Máy chủ</th>
                  <th className='py-2.5 px-3'>Trạng thái</th>
                  <th className='py-2.5 px-3'>CPU</th>
                  <th className='py-2.5 px-3'>RAM</th>
                  <th className='py-2.5 px-3'>Lưu trữ</th>
                </tr>
              </thead>
              <tbody className='divide-y divide-border/60'>
                {filteredHosts.length === 0 ? (
                  <tr>
                    <td colSpan={5} className='py-6 text-center text-muted-foreground'>
                      {loading
                        ? 'Đang tải trạng thái telemetry trực tiếp...'
                        : 'Chưa có dữ liệu máy chủ phù hợp.'}
                    </td>
                  </tr>
                ) : (
                  filteredHosts.map((h) => (
                    <tr key={h.id}>
                      <td className='py-2.5 px-3 font-medium'>
                        {h.display_name || h.hostname || h.id}
                      </td>
                      <td className='py-2.5 px-3'>
                        <Badge
                          variant='outline'
                          className={`font-mono text-xs ${statusBadgeStyle(h.freshness || h.status)}`}
                        >
                          {h.freshness || h.status || 'UNKNOWN'}
                        </Badge>
                      </td>
                      <td className='py-2.5 px-3 font-mono'>
                        {h.cpu_usage_percent !== undefined ? `${h.cpu_usage_percent}%` : '—'}
                      </td>
                      <td className='py-2.5 px-3 font-mono'>
                        {h.ram_total_gb ? `${h.ram_used_gb ?? 0} / ${h.ram_total_gb} GiB` : '—'}
                      </td>
                      <td className='py-2.5 px-3 font-mono'>
                        {h.disk_usage_percent !== undefined ? `${h.disk_usage_percent}%` : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
