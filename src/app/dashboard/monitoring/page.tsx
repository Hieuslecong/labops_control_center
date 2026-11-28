import PageContainer from '@/components/layout/page-container';
import { requireAdmin } from '@/lib/auth-guard';
import { MonitoringLivePanel } from '@/features/monitoring/components/monitoring-live-panel';

export const metadata = {
  title: 'Giám sát và cảnh báo - LabOps Control Center',
  description:
    'Giám sát hạ tầng tập trung qua Beszel, NVML và psutil kèm nhãn nguồn dữ liệu và độ tươi'
};

export default async function MonitoringPage() {
  await requireAdmin();
  return (
    <PageContainer
      pageTitle='Giám sát Hạ tầng và Cảnh báo (Beszel & NVML)'
      pageDescription='Theo dõi số liệu CPU, RAM, đĩa, mạng và GPU theo thời gian thực với thông tin nguồn thu thập (source), thời điểm cập nhật (collected_at) và độ tươi (ONLINE / STALE / OFFLINE / UNKNOWN)'
    >
      <MonitoringLivePanel />
    </PageContainer>
  );
}
