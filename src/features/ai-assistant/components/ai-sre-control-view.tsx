/* oxlint-disable react/set-state-in-effect */
'use client';

import React, { useCallback, useState, useEffect, useRef } from 'react';
import Link from 'next/link';
import {
  IconSparkles,
  IconCheck,
  IconAlertCircle,
  IconFileText,
  IconSend,
  IconRefresh,
  IconSettings,
  IconShield,
  IconHistory,
  IconDownload,
  IconServer,
  IconBan,
  IconKey,
  IconUserCheck,
  IconTrash
} from '@tabler/icons-react';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  AssistantV4Panel,
  type V51RuntimeStatus,
  extractChatCommandError,
  formatAssistantRouteLabel
} from './assistant-v4-panel';
import { formatIctTime } from '@/features/jobs/api/service';

interface ChatGoalEntry {
  goal_id?: string;
  requested_outcome?: string;
  status?: string;
  blocker?: string | null;
}

interface ChatEntry {
  sender: string;
  text: string;
  tool_traces?: Array<{ tool: string; status: string }>;
  evidence_timestamps?: string[];
  context_scope?: string;
  ai_used?: boolean;
  v4_route?: string;
  v4_intent?: string;
  v4_session_id?: string;
  proposal_id?: string;
  goal_ledger?: ChatGoalEntry[];
}

interface OverviewHostItem {
  host_id: string;
  display_name?: string;
  hostname?: string;
  source?: string;
  last_heartbeat_at?: string | null;
  status?: string;
  freshness_status?: string;
}

interface OverviewPayload {
  system_health?: string;
  ai_gateway?: { status?: string };
  zalo_status?: string;
  open_incidents_count?: number;
  p0_incidents_count?: number;
  active_model?: string;
  linked_identities_count?: number;
  consumer?: { is_polling?: boolean };
  quota?: {
    total_limit?: number;
    total_sent?: number;
    percent_used?: number;
    standard_remaining?: number | string;
    critical_remaining?: number | string;
    ai_requests?: number;
  };
  hosts?: OverviewHostItem[];
}

interface ReportItem {
  id: string;
  title: string;
  report_type?: string;
  author?: string;
  created_at?: string;
  summary?: { infrastructure?: string };
  content?: string;
}

interface IncidentItem {
  incident_id: string;
  source?: string;
  severity?: string;
  confidence?: string;
  status: string;
  title: string;
  resource_id?: string;
  owner_id?: string | null;
  occurrence_count?: number;
  recommended_action?: string | null;
}

interface IdentityLinkItem {
  id: string;
  username: string;
  role: string;
  zalo_user_id?: string | null;
  status: string;
}

interface SubscriptionItem {
  id: string;
  username: string;
  role: string;
  recipient_zalo_id: string;
  enabled?: boolean;
  receive_p0?: boolean;
  receive_daily_report?: boolean;
  receive_repo_alerts?: boolean;
}

interface BotConfigPayload {
  authorized_users?: string[];
  ai_model?: string;
  zalo_token_masked?: string;
}

interface ConfigUpdatePayload {
  ai_model: string;
  authorized_users: string[];
  bot_token?: string;
}

interface ToolAuditItem {
  id: string;
  actor_username: string;
  tool_name: string;
  status: string;
}

interface ToolsPayload {
  read_only_tools?: string[];
  tool_audit?: ToolAuditItem[];
}

interface OutboxItem {
  id: string;
  event_type?: string;
  status: string;
  recipient_id: string;
  message_snippet?: string;
}

interface HistoryPayload {
  notification_outbox?: OutboxItem[];
  outbox?: OutboxItem[];
}

interface DailyBriefRunItem {
  id: string;
  period_key: string;
  status: string;
  delivery_state?: {
    provider_message_id?: string;
    error?: string;
  };
}

interface DailyBriefStatusPayload {
  config?: {
    enabled?: boolean;
    target_display_name?: string;
    target_role?: string;
    target_zalo_id?: string;
    schedule_time?: string;
    timezone?: string;
  };
  verification?: {
    verified?: boolean;
    status?: string;
  };
  next_scheduled_at?: string | null;
  last_successful_at?: string | null;
  last_error?: string | null;
  latest_run?: {
    zalo_summary?: string;
  } | null;
  runs?: DailyBriefRunItem[];
}

interface DailyPreviewReportPayload {
  zalo_summary?: string;
}

interface GeneratedCodePayload {
  username: string;
  role: string;
  code: string;
  instruction?: string;
}

interface V5StatusSummary {
  ownership?: string;
  v5_enabled?: boolean;
  v5_shadow_mode?: boolean;
  knowledge_index?: {
    active_chunks?: number;
    active_documents?: number;
    total_chunks?: number;
    active_docs?: number;
  };
}

export default function AIAssistantView() {
  const [activeTab, setActiveTab] = useState('overview');
  const [loading, setLoading] = useState(true);
  const [overview, setOverview] = useState<OverviewPayload | null>(null);
  const [v5Status, setV5Status] = useState<V5StatusSummary | null>(null);
  const [v51Status, setV51Status] = useState<V51RuntimeStatus | null>(null);
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [identityLinks, setIdentityLinks] = useState<IdentityLinkItem[]>([]);
  const [subscriptions, setSubscriptions] = useState<SubscriptionItem[]>([]);
  const [config, setConfig] = useState<BotConfigPayload | null>(null);
  const [tools, setTools] = useState<ToolsPayload | null>(null);
  const [history, setHistory] = useState<HistoryPayload | null>(null);
  const [dailyBriefStatus, setDailyBriefStatus] = useState<DailyBriefStatusPayload | null>(null);
  const [dailyPreviewReport, setDailyPreviewReport] = useState<DailyPreviewReportPayload | null>(
    null
  );
  const [dailyActionLoading, setDailyActionLoading] = useState(false);
  const [dailyActionMsg, setDailyActionMsg] = useState<string | null>(null);

  const [chatInput, setChatInput] = useState('');
  const [chatLog, setChatLog] = useState<ChatEntry[]>([
    {
      sender: 'assistant',
      text: 'Xin chào! Tôi là LabOps Personal AI Agent V5 (Governed Agentic RAG). Bạn có thể đặt câu hỏi bằng tiếng Việt tự nhiên hoặc chạy /status, /incidents, /jobs, /tasks, /memory, /compare, /who admin, /settings, /new, /clear.'
    }
  ]);
  const [sending, setSending] = useState(false);
  const chatLogContainerRef = useRef<HTMLDivElement | null>(null);
  const [reportGenLoading, setReportGenLoading] = useState(false);
  const [dailyGenLoading, setDailyGenLoading] = useState(false);
  const [evalLoading, setEvalLoading] = useState(false);
  const [saveConfigSuccess, setSaveConfigSuccess] = useState(false);

  // Config & Identity forms
  const [editToken, setEditToken] = useState('');
  const [editUsers, setEditUsers] = useState('');
  const [editModel, setEditModel] = useState('model_free');

  const [linkUsername, setLinkUsername] = useState('');
  const [linkRole, setLinkRole] = useState('RESEARCHER');
  const [generatedCodeInfo, setGeneratedCodeInfo] = useState<GeneratedCodePayload | null>(null);

  const fetchData = useCallback(async () => {
    setLoading(true);
    try {
      const [
        ovRes,
        v5Res,
        v51Res,
        repRes,
        incRes,
        linkRes,
        subRes,
        cfgRes,
        toolRes,
        histRes,
        dbRes
      ] = await Promise.all([
        fetch('/api/labops/ai-assistant/overview'),
        fetch('/api/labops/ai-assistant/v5/status'),
        fetch('/api/labops/ai-assistant/v5.1/status'),
        fetch('/api/labops/ai-assistant/reports'),
        fetch('/api/labops/ai-assistant/incidents?limit=50'),
        fetch('/api/labops/ai-assistant/identity-links'),
        fetch('/api/labops/ai-assistant/subscriptions'),
        fetch('/api/labops/ai-assistant/config'),
        fetch('/api/labops/ai-assistant/tools'),
        fetch('/api/labops/ai-assistant/history'),
        fetch('/api/labops/ai-assistant/daily-brief/status')
      ]);

      if (ovRes.ok) setOverview(await ovRes.json());
      if (v5Res.ok) setV5Status(await v5Res.json());
      if (v51Res.ok) setV51Status(await v51Res.json());
      if (repRes.ok) {
        const rData = await repRes.json();
        setReports(rData.reports || []);
      }
      if (incRes.ok) {
        const iData = await incRes.json();
        setIncidents(iData.incidents || []);
      }
      if (linkRes.ok) {
        const lData = await linkRes.json();
        setIdentityLinks(lData.links || []);
      }
      if (subRes.ok) {
        const sData = await subRes.json();
        setSubscriptions(sData.subscriptions || []);
      }
      if (cfgRes.ok) {
        const cData = await cfgRes.json();
        setConfig(cData);
        setEditUsers((cData.authorized_users || []).join(', '));
        setEditModel(cData.ai_model || 'model_free');
      }
      if (toolRes.ok) setTools(await toolRes.json());
      if (histRes.ok) setHistory(await histRes.json());
      if (dbRes.ok) setDailyBriefStatus(await dbRes.json());
    } catch (e) {
      console.error('Lỗi tải dữ liệu AI SRE v2:', e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchData();
  }, [fetchData]);

  useEffect(() => {
    const container = chatLogContainerRef.current;
    if (container && (chatLog.length > 0 || sending)) {
      container.scrollTop = container.scrollHeight;
    }
  }, [chatLog.length, sending]);

  const handleSendCommand = async (cmdText?: string) => {
    const text = (cmdText || chatInput).trim();
    if (!text || sending) return;

    setChatLog((prev) => [...prev, { sender: 'user', text }]);
    if (!cmdText) setChatInput('');
    setSending(true);

    try {
      const res = await fetch('/api/labops/ai-assistant/command', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: text })
      });
      const rawText = await res.text();
      let data: Record<string, unknown> = {};
      try {
        data = rawText ? (JSON.parse(rawText) as Record<string, unknown>) : {};
      } catch {
        data = rawText ? { detail: rawText } : {};
      }
      if (!res.ok) {
        const errMsg = extractChatCommandError(data, res.status);
        setChatLog((prev) => [
          ...prev,
          {
            sender: 'assistant',
            text: `❌ ${errMsg}`
          }
        ]);
        return;
      }
      const replyStr =
        typeof data.reply === 'string' && data.reply.trim()
          ? data.reply
          : data.success
            ? 'Đã thực thi thành công.'
            : extractChatCommandError(data, res.status);
      const rawPlan =
        data.plan && typeof data.plan === 'object' ? (data.plan as { plan_id?: unknown }) : null;
      const proposalId =
        typeof data.proposal_id === 'string' && data.proposal_id
          ? data.proposal_id
          : typeof rawPlan?.plan_id === 'string' && rawPlan.plan_id
            ? rawPlan.plan_id
            : undefined;
      const goalLedger = Array.isArray(data.goal_ledger)
        ? (data.goal_ledger as ChatGoalEntry[])
        : undefined;
      setChatLog((prev) => [
        ...prev,
        {
          sender: 'assistant',
          text: replyStr,
          tool_traces: Array.isArray(data.tool_traces)
            ? (data.tool_traces as ChatEntry['tool_traces'])
            : undefined,
          evidence_timestamps: Array.isArray(data.evidence_timestamps)
            ? (data.evidence_timestamps as string[])
            : undefined,
          context_scope: typeof data.context_scope === 'string' ? data.context_scope : undefined,
          ai_used: typeof data.ai_used === 'boolean' ? data.ai_used : undefined,
          v4_route:
            typeof data.route === 'string'
              ? data.route
              : typeof data.v4_route === 'string'
                ? data.v4_route
                : undefined,
          v4_intent:
            typeof data.intent === 'string'
              ? data.intent
              : typeof data.v4_intent === 'string'
                ? data.v4_intent
                : undefined,
          v4_session_id:
            typeof data.session_id === 'string'
              ? data.session_id
              : typeof data.v4_session_id === 'string'
                ? data.v4_session_id
                : undefined,
          proposal_id: proposalId,
          goal_ledger: goalLedger
        }
      ]);
      void fetchData();
    } catch {
      setChatLog((prev) => [
        ...prev,
        { sender: 'assistant', text: '❌ Lỗi kết nối tới dịch vụ AI SRE Assistant backend.' }
      ]);
    } finally {
      setSending(false);
    }
  };

  const handleGenerateReport = async (daily = false) => {
    if (daily) setDailyGenLoading(true);
    else setReportGenLoading(true);
    try {
      const endpoint = daily
        ? '/api/labops/ai-assistant/reports/generate-daily?force=true'
        : '/api/labops/ai-assistant/reports/generate';
      const res = await fetch(endpoint, { method: 'POST' });
      if (res.ok) await fetchData();
    } finally {
      setDailyGenLoading(false);
      setReportGenLoading(false);
    }
  };

  const handleDailyPreview = async () => {
    setDailyActionLoading(true);
    setDailyActionMsg(null);
    try {
      const res = await fetch('/api/labops/ai-assistant/daily-brief/preview?force=true', {
        method: 'POST'
      });
      const data = await res.json();
      if (res.ok) {
        setDailyPreviewReport(data.report);
        setDailyActionMsg('Đã tạo bản xem trước (Dry-run) từ dữ liệu thật. Chưa gửi qua Zalo.');
        await fetchData();
      } else {
        setDailyActionMsg(`Lỗi tạo preview: ${data.detail || 'Unknown error'}`);
      }
    } finally {
      setDailyActionLoading(false);
    }
  };

  const handleToggleDailyEnabled = async (enabled: boolean) => {
    setDailyActionLoading(true);
    setDailyActionMsg(null);
    try {
      const res = await fetch('/api/labops/ai-assistant/daily-brief/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled })
      });
      if (res.ok) {
        setDailyBriefStatus(await res.json());
        setDailyActionMsg(
          enabled ? 'Đã bật lịch gửi Daily Brief 08:00.' : 'Đã tạm tắt lịch gửi tự động.'
        );
      }
    } finally {
      setDailyActionLoading(false);
    }
  };

  const handleVerifyDailyAdminBind = async () => {
    setDailyActionLoading(true);
    setDailyActionMsg(null);
    try {
      const res = await fetch('/api/labops/ai-assistant/daily-brief/config', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ verify_admin_link: true })
      });
      const data = await res.json();
      if (res.ok) {
        setDailyBriefStatus(data);
        setDailyActionMsg(
          data?.verification?.verified
            ? 'Đã xác minh liên kết Admin Hiếu Lê với Zalo Bot thành công.'
            : data?.verification?.instruction ||
                'Chưa ghi nhận chat_id 1-1 hợp lệ từ tài khoản Zalo đích.'
        );
      }
    } finally {
      setDailyActionLoading(false);
    }
  };

  const handleDailyTestDelivery = async () => {
    if (
      !window.confirm(
        'Xác nhận gửi 01 tin nhắn Daily Executive Brief kiểm thử thật tới Zalo Hiếu Lê (0c00ed813eccd7928edd)?'
      )
    ) {
      return;
    }
    setDailyActionLoading(true);
    setDailyActionMsg(null);
    try {
      const res = await fetch('/api/labops/ai-assistant/daily-brief/test-delivery', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirm: true })
      });
      const data = await res.json();
      if (res.ok && data.success) {
        setDailyActionMsg(
          `Đã gửi kiểm thử thành công tới ${data.delivery?.recipient_id} (MsgID: ${data.delivery?.provider_message_id || 'accepted'}).`
        );
        await fetchData();
      } else {
        setDailyActionMsg(`Không thể gửi kiểm thử: ${data.detail || data.status || 'Lỗi gửi tin'}`);
      }
    } finally {
      setDailyActionLoading(false);
    }
  };

  const handleDailyRetry = async (periodKey: string) => {
    setDailyActionLoading(true);
    setDailyActionMsg(null);
    try {
      const res = await fetch(`/api/labops/ai-assistant/daily-brief/retry/${periodKey}`, {
        method: 'POST'
      });
      const data = await res.json();
      if (res.ok) {
        setDailyActionMsg(`Retry kỳ ${periodKey}: ${data.status || 'OK'}`);
        await fetchData();
      } else {
        setDailyActionMsg(`Retry thất bại: ${data.detail || 'Error'}`);
      }
    } finally {
      setDailyActionLoading(false);
    }
  };

  const handleIncidentAction = async (incidentId: string, action: 'ack' | 'resolve') => {
    const res = await fetch(`/api/labops/ai-assistant/incidents/${incidentId}/${action}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ note: `${action.toUpperCase()} via SRE Dashboard` })
    });
    if (res.ok) await fetchData();
  };

  const handleEvaluateNow = async () => {
    setEvalLoading(true);
    try {
      await fetch('/api/labops/ai-assistant/incidents/evaluate', { method: 'POST' });
      await fetchData();
    } finally {
      setEvalLoading(false);
    }
  };

  const handleGenerateLinkCode = async (e: React.SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (!linkUsername.trim()) return;
    const res = await fetch('/api/labops/ai-assistant/identity-links/code', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: linkUsername.trim(), role: linkRole, ttl_minutes: 15 })
    });
    if (res.ok) {
      setGeneratedCodeInfo(await res.json());
      setLinkUsername('');
      await fetchData();
    }
  };

  const handleRevokeLink = async (linkId: string) => {
    const res = await fetch(`/api/labops/ai-assistant/identity-links/${linkId}`, {
      method: 'DELETE'
    });
    if (res.ok) await fetchData();
  };

  const handleToggleSub = async (recipientZaloId: string, field: string, value: boolean) => {
    const res = await fetch('/api/labops/ai-assistant/subscriptions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ recipient_zalo_id: recipientZaloId, [field]: value })
    });
    if (res.ok) await fetchData();
  };

  const handleSaveConfig = async (e: React.SyntheticEvent<HTMLFormElement>) => {
    e.preventDefault();
    setSaveConfigSuccess(false);
    const payload: ConfigUpdatePayload = {
      ai_model: editModel,
      authorized_users: editUsers
        .split(',')
        .map((u) => u.trim())
        .filter(Boolean)
    };
    if (editToken.trim()) payload.bot_token = editToken.trim();
    const res = await fetch('/api/labops/ai-assistant/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (res.ok) {
      setSaveConfigSuccess(true);
      setEditToken('');
      fetchData();
      setTimeout(() => setSaveConfigSuccess(false), 3000);
    }
  };

  const repoIncidents = incidents.filter((i) => i.source === 'repository_guard');
  const openIncidentsCount = overview?.open_incidents_count ?? 0;
  const isV51Active =
    Boolean(v51Status?.v5_1_enabled) || String(v5Status?.ownership || '').startsWith('V51');
  const isV5Active =
    v5Status?.ownership === 'V5_ACTIVE' || isV51Active || Boolean(v5Status?.v5_enabled);
  const versionTag =
    v5Status?.ownership === 'V51_ACTIVE'
      ? 'V5.1'
      : v5Status?.ownership === 'V51_SHADOW'
        ? 'V5.1 (Shadow)'
        : v5Status?.ownership === 'V51_STAGING'
          ? 'V5.1 (Staging)'
          : v5Status?.ownership === 'V5_ACTIVE'
            ? 'V5'
            : v5Status?.ownership === 'V5_SHADOW'
              ? 'V5 (Shadow)'
              : 'V4/V5';

  return (
    <div className='space-y-6' data-vendor-ready={Boolean(IconBan)}>
      {/* Header Info Banner */}
      <div className='flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 p-4 rounded-xl border bg-card'>
        <div className='flex items-center gap-3'>
          <div className='p-2.5 rounded-lg bg-primary/10 text-primary'>
            <IconSparkles className='h-6 w-6' />
          </div>
          <div>
            <h2 className='text-lg font-bold'>
              LabOps Personal AI Agent {versionTag} &amp; Zalo SRE Operations
            </h2>
            <p className='text-xs text-muted-foreground'>
              System-Aware Agentic RAG • Incident Engine • Persistent Memory &amp; Watch Rules •
              RBAC Danh tính Zalo
            </p>
          </div>
        </div>
        <div className='flex flex-wrap items-center gap-2'>
          <Button
            variant={activeTab === 'v4' ? 'default' : 'outline'}
            size='sm'
            onClick={() => setActiveTab('v4')}
          >
            <IconSparkles className='h-4 w-4 mr-1' />
            {isV51Active ? 'V5.1' : isV5Active ? 'V5' : 'V4/V5'} Control Plane
          </Button>
          <Button variant='outline' size='sm' onClick={fetchData} disabled={loading}>
            <IconRefresh className={`h-4 w-4 mr-1 ${loading ? 'animate-spin' : ''}`} />
            Làm mới
          </Button>
          {v5Status?.ownership && (
            <Badge variant={isV5Active ? 'default' : 'outline'} className='font-mono text-xs'>
              Mode: {v5Status.ownership}
            </Badge>
          )}
          {v51Status?.v5_1_enabled && (
            <Badge variant='secondary' className='font-mono text-xs'>
              Runtime: {v51Status.runtime_name} ({v51Status.state}) •{' '}
              {v51Status.served_model || 'model_free'}
              {v51Status.free_only_verified ? ' (Free)' : ''}
            </Badge>
          )}
          <Badge variant='outline' className='font-mono text-xs'>
            Health: {overview?.system_health || 'UNKNOWN'}
          </Badge>
          <Badge variant='outline' className='font-mono text-xs'>
            AI Gateway: {overview?.ai_gateway?.status || 'UNKNOWN'}
          </Badge>
          <Badge variant='outline' className='font-mono text-xs'>
            Zalo: {overview?.zalo_status || 'CHECKING'}
          </Badge>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={setActiveTab} className='w-full'>
        <TabsList className='flex w-full flex-wrap !h-auto group-data-horizontal/tabs:!h-auto min-h-10 gap-1 p-1'>
          <TabsTrigger value='overview' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconServer className='h-3.5 w-3.5 mr-1' />
            Tổng quan &amp; AI
          </TabsTrigger>
          <TabsTrigger value='incidents' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconAlertCircle className='h-3.5 w-3.5 mr-1' />
            Sự cố ({openIncidentsCount})
          </TabsTrigger>
          <TabsTrigger value='repo-security' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconShield className='h-3.5 w-3.5 mr-1' />
            An ninh Repo ({repoIncidents.length})
          </TabsTrigger>
          <TabsTrigger value='reports' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconFileText className='h-3.5 w-3.5 mr-1' />
            Báo cáo
          </TabsTrigger>
          <TabsTrigger value='config' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconUserCheck className='h-3.5 w-3.5 mr-1' />
            Định danh &amp; Cấu hình
          </TabsTrigger>
          <TabsTrigger value='history' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconHistory className='h-3.5 w-3.5 mr-1' />
            Outbox &amp; Tools
          </TabsTrigger>
          <TabsTrigger value='v4' className='!h-auto flex-1 min-w-[130px] text-xs py-2'>
            <IconSparkles className='h-3.5 w-3.5 mr-1' />
            Personal AI {isV51Active ? 'V5.1' : isV5Active ? 'V5' : 'V4/V5'}
          </TabsTrigger>
        </TabsList>

        {/* TAB 1: TỔNG QUAN & AI AGENT CHAT */}
        <TabsContent value='overview' className='space-y-4 pt-3'>
          <div className='grid gap-4 md:grid-cols-4'>
            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>Zalo Outbound Quota</CardTitle>
                <CardDescription className='text-xs'>
                  Cấu hình nội bộ ({overview?.quota?.total_limit || 3000}/tháng)
                </CardDescription>
              </CardHeader>
              <CardContent className='space-y-2 text-xs'>
                <div className='flex justify-between font-medium'>
                  <span>Đã gửi: {overview?.quota?.total_sent || 0}</span>
                  <span>{overview?.quota?.percent_used || 0}%</span>
                </div>
                <div className='w-full h-2 rounded-full bg-muted overflow-hidden'>
                  <div
                    className='h-full bg-primary transition-all'
                    style={{ width: `${Math.min(100, overview?.quota?.percent_used || 0)}%` }}
                  />
                </div>
                <div className='flex justify-between text-muted-foreground pt-1'>
                  <span>Thường: {overview?.quota?.standard_remaining ?? 'N/A'}</span>
                  <span className='text-amber-600'>
                    Khẩn: {overview?.quota?.critical_remaining ?? 'N/A'}
                  </span>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>Incident Center</CardTitle>
                <CardDescription className='text-xs'>Trạng thái sự cố đang mở</CardDescription>
              </CardHeader>
              <CardContent className='space-y-1.5 text-xs'>
                <div className='text-2xl font-bold'>{openIncidentsCount}</div>
                <div className='text-muted-foreground'>
                  P0 Nghiêm trọng:{' '}
                  <strong className='text-destructive'>{overview?.p0_incidents_count ?? 0}</strong>
                </div>
                <Button
                  size='sm'
                  variant='outline'
                  className='h-7 text-xs w-full mt-1'
                  onClick={() => setActiveTab('incidents')}
                >
                  Mở Incident Center
                </Button>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>AI Gateway Engine</CardTitle>
                <CardDescription className='text-xs'>
                  Model: {overview?.active_model || 'N/A'}
                </CardDescription>
              </CardHeader>
              <CardContent className='space-y-1 text-xs'>
                <div className='flex justify-between'>
                  <span>Trạng thái:</span>
                  <Badge variant='outline' className='font-mono text-xs'>
                    {overview?.ai_gateway?.status || 'UNKNOWN'}
                  </Badge>
                </div>
                <div className='flex justify-between'>
                  <span>Lượt AI:</span>
                  <span className='font-mono font-bold'>{overview?.quota?.ai_requests ?? 0}</span>
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>SRE Worker &amp; Lease</CardTitle>
                <CardDescription className='text-xs'>DB Lease chống chạy trùng</CardDescription>
              </CardHeader>
              <CardContent className='space-y-1 text-xs'>
                <div className='flex justify-between'>
                  <span>Polling:</span>
                  <Badge variant='outline' className='font-mono text-xs'>
                    {overview?.consumer?.is_polling ? 'ACTIVE' : 'OFFLINE'}
                  </Badge>
                </div>
                <div className='flex justify-between'>
                  <span>Identity Links:</span>
                  <span className='font-mono font-bold'>
                    {overview?.linked_identities_count ?? 0}
                  </span>
                </div>
              </CardContent>
            </Card>
          </div>

          {/* Live Nodes Telemetry (Non-Hardcoded) */}
          <Card>
            <CardHeader className='pb-2'>
              <CardTitle className='text-sm font-semibold'>
                Trạng thái Node Thời gian thực (Telemetry Freshness)
              </CardTitle>
            </CardHeader>
            <CardContent className='grid gap-2 md:grid-cols-2 text-xs'>
              {(overview?.hosts || []).length === 0 ? (
                <p className='text-muted-foreground'>
                  Chưa nhận được telemetry từ host nào (UNKNOWN).
                </p>
              ) : (
                (overview?.hosts || []).map((h) => (
                  <div
                    key={h.host_id}
                    className='p-2.5 rounded-lg border flex items-center justify-between'
                  >
                    <div>
                      <div className='font-semibold'>{h.display_name || h.hostname}</div>
                      <div className='text-muted-foreground font-mono text-xs'>
                        id={h.host_id} • src={h.source} • hb=
                        {h.last_heartbeat_at ? formatIctTime(h.last_heartbeat_at) : 'N/A'}
                      </div>
                    </div>
                    <Badge variant='outline' className='font-mono'>
                      {h.status} ({h.freshness_status})
                    </Badge>
                  </div>
                ))
              )}
            </CardContent>
          </Card>

          {/* AI SRE Chat & Investigation Traces */}
          <Card>
            <CardHeader className='pb-2'>
              <div className='flex flex-wrap items-center justify-between gap-2'>
                <div>
                  <CardTitle className='text-sm font-semibold'>
                    AI SRE Agent Investigation Chat
                  </CardTitle>
                  <CardDescription className='text-xs'>
                    Gọi công cụ đọc schema-validated có RBAC • Hiển thị tool traces &amp; evidence
                    timestamps
                  </CardDescription>
                </div>
                <div className='flex flex-wrap gap-1'>
                  {[
                    '/status',
                    '/requests',
                    '/incidents',
                    '/jobs',
                    '/tasks',
                    '/memory',
                    '/compare',
                    '/who admin',
                    '/settings',
                    '/new',
                    '/clear',
                    '/quota'
                  ].map((cmd) => (
                    <Button
                      key={cmd}
                      variant='outline'
                      size='sm'
                      className='h-7 text-xs font-mono'
                      onClick={() => handleSendCommand(cmd)}
                      disabled={sending}
                    >
                      {cmd}
                    </Button>
                  ))}
                  <Button
                    variant='secondary'
                    size='sm'
                    className='h-7 text-xs'
                    onClick={() =>
                      handleSendCommand('Kiểm tra nhiệt độ GPU và trạng thái máy chủ hiện tại')
                    }
                    disabled={sending}
                  >
                    Thử chat AI {isV51Active ? 'V5.1' : isV5Active ? 'V5' : 'V4/V5'}
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className='space-y-3'>
              <div
                ref={chatLogContainerRef}
                className='h-64 overflow-y-auto rounded-lg border bg-muted/30 p-3 space-y-3 text-xs font-mono'
              >
                {chatLog.map((m, idx) => (
                  <div
                    key={idx}
                    className={`flex flex-col ${m.sender === 'user' ? 'items-end' : 'items-start'}`}
                  >
                    <span className='text-xs text-muted-foreground mb-1 flex flex-wrap items-center gap-1.5'>
                      <span>
                        {m.sender === 'user' ? 'Bạn' : formatAssistantRouteLabel(m.v4_route)}
                        {m.context_scope ? ` (${m.context_scope})` : ''}
                      </span>
                      {m.v4_intent && (
                        <Badge variant='outline' className='text-xs h-5 px-1.5'>
                          {m.v4_intent}
                        </Badge>
                      )}
                      {m.v4_session_id && (
                        <Badge variant='outline' className='text-xs h-5 px-1.5'>
                          {m.v4_session_id}
                        </Badge>
                      )}
                    </span>
                    <div
                      className={`max-w-[88%] rounded-lg p-2.5 whitespace-pre-wrap ${
                        m.sender === 'user'
                          ? 'bg-primary text-primary-foreground'
                          : 'bg-card border text-card-foreground'
                      }`}
                    >
                      {m.text}
                      {((m.tool_traces && m.tool_traces.length > 0) ||
                        m.proposal_id ||
                        (m.goal_ledger && m.goal_ledger.length > 0)) && (
                        <div className='mt-2 pt-2 border-t text-xs text-muted-foreground space-y-0.5'>
                          {m.proposal_id && <div>Plan: {m.proposal_id}</div>}
                          {m.goal_ledger && m.goal_ledger.length > 0 && (
                            <div>
                              Goals:{' '}
                              {m.goal_ledger
                                .map((g) => `${g.goal_id || 'g'}[${g.status || 'OK'}]`)
                                .join(', ')}
                            </div>
                          )}
                          {m.tool_traces && m.tool_traces.length > 0 && (
                            <div>
                              Tools: {m.tool_traces.map((t) => `${t.tool}[${t.status}]`).join(', ')}
                            </div>
                          )}
                          {m.evidence_timestamps && m.evidence_timestamps.length > 0 && (
                            <div>Evidence: {formatIctTime(m.evidence_timestamps[0])}</div>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                ))}
                {sending && (
                  <div className='text-xs text-muted-foreground animate-pulse'>
                    Đang điều tra qua Read-Only Tools...
                  </div>
                )}
              </div>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  handleSendCommand();
                }}
                className='flex gap-2'
              >
                <Input
                  id='zalo-chat-message-input'
                  name='zaloChatMessage'
                  aria-label='Nhập lệnh hoặc câu hỏi cho Zalo AI Assistant'
                  value={chatInput}
                  onChange={(e) => setChatInput(e.target.value)}
                  placeholder='Ví dụ: Tại sao Workstation hôm nay chậm? hoặc /incidents'
                  className='text-xs font-mono'
                  disabled={sending}
                />
                <Button type='submit' size='sm' disabled={sending || !chatInput.trim()}>
                  <IconSend className='h-4 w-4 mr-1' />
                  Gửi
                </Button>
              </form>
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 2: TRUNG TÂM SỰ CỐ */}
        <TabsContent value='incidents' className='space-y-4 pt-3'>
          <div className='flex flex-wrap items-center justify-between gap-2 p-4 rounded-xl border bg-card'>
            <div>
              <h3 className='text-sm font-bold'>Unified Incident Center</h3>
              <p className='text-xs text-muted-foreground'>
                Deduplicate theo fingerprint • Lifecycle: OPEN → ACKNOWLEDGED → INVESTIGATING →
                RESOLVED
              </p>
            </div>
            <Button size='sm' variant='outline' onClick={handleEvaluateNow} disabled={evalLoading}>
              <IconRefresh className={`h-3.5 w-3.5 mr-1 ${evalLoading ? 'animate-spin' : ''}`} />
              Đánh giá Telemetry ngay
            </Button>
          </div>

          <div className='space-y-2.5'>
            {incidents.length === 0 ? (
              <Card>
                <CardContent className='p-6 text-center text-xs text-muted-foreground'>
                  Hiện chưa có sự cố nào được ghi nhận.
                </CardContent>
              </Card>
            ) : (
              incidents.map((inc) => (
                <Card key={inc.incident_id}>
                  <CardContent className='p-3.5 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs'>
                    <div className='space-y-1'>
                      <div className='flex flex-wrap items-center gap-1.5'>
                        <Badge
                          variant={inc.severity === 'P0' ? 'destructive' : 'outline'}
                          className='font-mono'
                        >
                          {inc.severity}
                        </Badge>
                        <Badge variant='outline' className='font-mono'>
                          {inc.confidence}
                        </Badge>
                        <Badge variant='secondary' className='font-mono'>
                          {inc.status}
                        </Badge>
                        <span className='font-mono font-bold text-primary'>{inc.incident_id}</span>
                        <span className='font-semibold'>{inc.title}</span>
                      </div>
                      <div className='text-muted-foreground font-mono'>
                        source={inc.source} • resource={inc.resource_id} • owner=
                        {inc.owner_id || 'system'} • count={inc.occurrence_count}
                      </div>
                      {inc.recommended_action && (
                        <div className='text-muted-foreground'>
                          Khuyến nghị: {inc.recommended_action}
                        </div>
                      )}
                    </div>
                    <div className='flex items-center gap-1.5 shrink-0'>
                      {inc.status === 'OPEN' && (
                        <Button
                          size='sm'
                          variant='outline'
                          className='h-7 text-xs'
                          onClick={() => handleIncidentAction(inc.incident_id, 'ack')}
                        >
                          Acknowledge
                        </Button>
                      )}
                      {inc.status !== 'RESOLVED' && (
                        <Button
                          size='sm'
                          className='h-7 text-xs'
                          onClick={() => handleIncidentAction(inc.incident_id, 'resolve')}
                        >
                          Resolve
                        </Button>
                      )}
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        {/* TAB 3: REPOSITORY SECURITY MAPPING */}
        <TabsContent value='repo-security' className='space-y-4 pt-3'>
          <Card>
            <CardHeader className='pb-2 flex flex-row items-center justify-between'>
              <div>
                <CardTitle className='text-sm font-bold'>
                  Sự cố An ninh Kho mã (Repository Guard Incidents)
                </CardTitle>
                <CardDescription className='text-xs'>
                  Mapping tự động giữa post-clone scan findings / scan failed với Incident Engine
                  &amp; Zalo Admin Alerts
                </CardDescription>
              </div>
              <Button
                nativeButton={false}
                render={
                  <Link href='/dashboard/security' aria-label='Mở Security Center'>
                    Mở Security Center
                  </Link>
                }
                size='sm'
                variant='outline'
              />
            </CardHeader>
            <CardContent className='space-y-2 text-xs'>
              {repoIncidents.length === 0 ? (
                <p className='text-muted-foreground py-4 text-center'>
                  Không có sự cố Repository Guard nào đang ghi nhận.
                </p>
              ) : (
                repoIncidents.map((inc) => (
                  <div
                    key={inc.incident_id}
                    className='p-2.5 rounded border flex flex-col sm:flex-row sm:items-center justify-between gap-2'
                  >
                    <div>
                      <div className='font-semibold'>{inc.title}</div>
                      <div className='text-muted-foreground font-mono'>
                        {inc.incident_id} • {inc.severity} • {inc.status} • owner=@{inc.owner_id}
                      </div>
                    </div>
                    {inc.status !== 'RESOLVED' && (
                      <Button
                        size='sm'
                        variant='outline'
                        className='h-7 text-xs'
                        onClick={() => handleIncidentAction(inc.incident_id, 'ack')}
                      >
                        Xác nhận
                      </Button>
                    )}
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 4: BÁO CÁO NGÀY & TUẦN */}
        <TabsContent value='reports' className='space-y-4 pt-3'>
          {/* Daily Executive Reporting Control Panel */}
          <Card>
            <CardHeader className='pb-3'>
              <div className='flex flex-wrap items-center justify-between gap-2'>
                <div>
                  <CardTitle className='text-sm font-bold'>
                    Daily Executive Reporting (08:00 GMT+7)
                  </CardTitle>
                  <CardDescription className='text-xs'>
                    Báo cáo điều hành tổng hợp 24 giờ • Gửi riêng DM cho Admin đã xác minh •
                    Idempotent &amp; Catch-up
                  </CardDescription>
                </div>
                <div className='flex flex-wrap items-center gap-2'>
                  <Button
                    size='sm'
                    variant={dailyBriefStatus?.config?.enabled ? 'default' : 'outline'}
                    onClick={() => handleToggleDailyEnabled(!dailyBriefStatus?.config?.enabled)}
                    disabled={dailyActionLoading}
                  >
                    {dailyBriefStatus?.config?.enabled
                      ? 'Lịch 08:00: ĐANG BẬT'
                      : 'Lịch 08:00: ĐANG TẮT'}
                  </Button>
                  <Button
                    size='sm'
                    variant='outline'
                    onClick={handleDailyPreview}
                    disabled={dailyActionLoading}
                  >
                    <IconFileText className='h-4 w-4 mr-1' />
                    Preview Report (Dry-run)
                  </Button>
                  <Button
                    size='sm'
                    variant='secondary'
                    onClick={handleDailyTestDelivery}
                    disabled={dailyActionLoading || !dailyBriefStatus?.verification?.verified}
                  >
                    <IconSend className='h-4 w-4 mr-1' />
                    Test Delivery
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent className='space-y-3 text-xs'>
              <div className='grid gap-3 md:grid-cols-4'>
                <div className='p-2.5 rounded border space-y-1'>
                  <div className='text-muted-foreground'>Người nhận &amp; Vai trò</div>
                  <div className='font-semibold'>
                    {dailyBriefStatus?.config?.target_display_name || 'Hiếu Lê'} (
                    {dailyBriefStatus?.config?.target_role || 'ADMIN'})
                  </div>
                  <div className='font-mono text-muted-foreground'>
                    {dailyBriefStatus?.config?.target_zalo_id || '0c00ed813eccd7928edd'}
                  </div>
                </div>
                <div className='p-2.5 rounded border space-y-1'>
                  <div className='text-muted-foreground'>Xác minh Định danh Zalo</div>
                  <div>
                    <Badge
                      variant={dailyBriefStatus?.verification?.verified ? 'default' : 'destructive'}
                      className='font-mono text-xs'
                    >
                      {dailyBriefStatus?.verification?.status || 'UNKNOWN'}
                    </Badge>
                  </div>
                  {!dailyBriefStatus?.verification?.verified && (
                    <Button
                      size='sm'
                      variant='outline'
                      className='h-6 text-xs mt-1'
                      onClick={handleVerifyDailyAdminBind}
                      disabled={dailyActionLoading}
                    >
                      Xác nhận liên kết từ chat
                    </Button>
                  )}
                </div>
                <div className='p-2.5 rounded border space-y-1'>
                  <div className='text-muted-foreground'>Lịch &amp; Múi giờ</div>
                  <div className='font-mono font-semibold'>
                    {dailyBriefStatus?.config?.schedule_time || '08:00'} •{' '}
                    {dailyBriefStatus?.config?.timezone || 'Asia/Ho_Chi_Minh'}
                  </div>
                  <div className='text-muted-foreground'>
                    Tiếp theo:{' '}
                    {dailyBriefStatus?.next_scheduled_at
                      ? formatIctTime(dailyBriefStatus.next_scheduled_at)
                      : 'N/A'}
                  </div>
                </div>
                <div className='p-2.5 rounded border space-y-1'>
                  <div className='text-muted-foreground'>Trạng thái Gửi gần nhất</div>
                  <div className='font-mono'>
                    {dailyBriefStatus?.last_successful_at
                      ? `Thành công: ${formatIctTime(dailyBriefStatus.last_successful_at)}`
                      : 'Chưa gửi kỳ nào'}
                  </div>
                  {dailyBriefStatus?.last_error && (
                    <div
                      className='text-destructive font-mono truncate'
                      title={dailyBriefStatus.last_error}
                    >
                      Lỗi: {dailyBriefStatus.last_error}
                    </div>
                  )}
                </div>
              </div>

              {dailyActionMsg && (
                <div className='p-2.5 rounded border bg-muted/40 font-mono text-xs'>
                  {dailyActionMsg}
                </div>
              )}

              {(dailyPreviewReport?.zalo_summary || dailyBriefStatus?.latest_run?.zalo_summary) && (
                <div className='space-y-1'>
                  <div className='font-semibold'>
                    Bản tin Zalo Preview (Chuẩn &lt; 2.000 ký tự):
                  </div>
                  <div className='p-3 rounded-lg bg-muted/40 border font-mono text-xs whitespace-pre-wrap max-h-72 overflow-y-auto'>
                    {dailyPreviewReport?.zalo_summary || dailyBriefStatus?.latest_run?.zalo_summary}
                  </div>
                </div>
              )}

              {(dailyBriefStatus?.runs || []).length > 0 && (
                <div className='space-y-1.5'>
                  <div className='font-semibold'>Lịch sử Daily Report Runs &amp; Delivery:</div>
                  <div className='space-y-1.5 max-h-56 overflow-y-auto'>
                    {(dailyBriefStatus?.runs || []).map((run) => {
                      const canRetry = [
                        'READY',
                        'FAILED',
                        'RETRY_PENDING',
                        'RECIPIENT_NOT_VERIFIED',
                        'MISSED_WINDOW'
                      ].includes(String(run.status || '').toUpperCase());
                      return (
                        <div
                          key={run.id}
                          className='p-2 rounded border flex flex-wrap items-center justify-between gap-2 font-mono'
                        >
                          <div>
                            <span className='font-bold'>{run.period_key}</span> •{' '}
                            <Badge variant='outline' className='text-xs'>
                              {run.status}
                            </Badge>
                            {run.delivery_state?.provider_message_id && (
                              <span className='text-muted-foreground ml-2'>
                                msg={run.delivery_state.provider_message_id}
                              </span>
                            )}
                            {run.delivery_state?.error && (
                              <span className='text-destructive ml-2'>
                                err={run.delivery_state.error}
                              </span>
                            )}
                          </div>
                          {canRetry && (
                            <Button
                              size='sm'
                              variant='outline'
                              className='h-6 text-xs'
                              onClick={() => handleDailyRetry(run.period_key)}
                              disabled={dailyActionLoading}
                            >
                              Retry
                            </Button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          <div className='flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 p-4 rounded-xl border bg-card'>
            <div>
              <h3 className='text-sm font-bold'>
                Lưu trữ Báo cáo Điều hành Ngày &amp; Báo cáo Tuần (Thứ 6 17:00)
              </h3>
              <p className='text-xs text-muted-foreground'>
                KPI tính toán deterministic trước khi tổng hợp • Không trùng lặp sau restart
              </p>
            </div>
            <div className='flex flex-wrap gap-2'>
              <Button
                size='sm'
                onClick={() => handleGenerateReport(true)}
                disabled={dailyGenLoading}
              >
                <IconFileText className='h-4 w-4 mr-1' />
                {dailyGenLoading ? 'Đang tạo...' : 'Tạo Daily Brief (08:00)'}
              </Button>
              <Button
                size='sm'
                variant='outline'
                onClick={() => handleGenerateReport(false)}
                disabled={reportGenLoading}
              >
                <IconFileText className='h-4 w-4 mr-1' />
                {reportGenLoading ? 'Đang tổng hợp...' : 'Tạo Báo cáo Tuần'}
              </Button>
            </div>
          </div>

          <div className='space-y-4'>
            {reports.length === 0 ? (
              <Card>
                <CardContent className='p-6 text-center text-xs text-muted-foreground'>
                  Chưa có báo cáo nào được tạo.
                </CardContent>
              </Card>
            ) : (
              reports.map((rpt) => (
                <Card key={rpt.id}>
                  <CardHeader className='pb-2'>
                    <div className='flex items-center justify-between'>
                      <CardTitle className='text-sm font-bold'>{rpt.title}</CardTitle>
                      <div className='flex items-center gap-2'>
                        <Badge variant='outline' className='text-xs font-mono'>
                          {rpt.report_type || 'WEEKLY'}
                        </Badge>
                        <a
                          href={`/api/labops/ai-assistant/reports/${rpt.id}/download`}
                          target='_blank'
                          rel='noopener noreferrer'
                        >
                          <Button variant='outline' size='sm' className='h-7 text-xs'>
                            <IconDownload className='h-3.5 w-3.5 mr-1' />
                            Tải Markdown
                          </Button>
                        </a>
                      </div>
                    </div>
                    <CardDescription className='text-xs'>
                      {rpt.author} • {formatIctTime(rpt.created_at)} • {rpt.summary?.infrastructure}
                    </CardDescription>
                  </CardHeader>
                  <CardContent>
                    <div className='p-3.5 rounded-lg bg-muted/40 border text-xs font-mono whitespace-pre-wrap max-h-80 overflow-y-auto'>
                      {rpt.content}
                    </div>
                  </CardContent>
                </Card>
              ))
            )}
          </div>
        </TabsContent>

        {/* TAB 5: ĐỊNH DANH ZALO, SUBSCRIPTIONS & CẤU HÌNH */}
        <TabsContent value='config' className='space-y-4 pt-3'>
          <div className='grid gap-4 md:grid-cols-2'>
            {/* Identity Link Generator */}
            <Card>
              <CardHeader>
                <CardTitle className='text-sm font-semibold flex items-center gap-1.5'>
                  <IconKey className='h-4 w-4' /> Liên kết Danh tính Zalo (Mã một lần)
                </CardTitle>
                <CardDescription className='text-xs'>
                  Chống giả mạo: Người dùng phải gửi `/link MÃ` từ tài khoản Zalo thực của mình.
                </CardDescription>
              </CardHeader>
              <CardContent className='space-y-3 text-xs'>
                <form onSubmit={handleGenerateLinkCode} className='flex flex-wrap gap-2'>
                  <Input
                    id='zalo-link-username-input'
                    name='zaloLinkUsername'
                    aria-label='Username LabOps cần liên kết Zalo'
                    value={linkUsername}
                    onChange={(e) => setLinkUsername(e.target.value)}
                    placeholder='Username LabOps (vd: tranglt, admin)'
                    className='text-xs font-mono flex-1'
                    required
                  />
                  <select
                    id='zalo-link-role-select'
                    name='zaloLinkRole'
                    aria-label='Vai trò tài khoản LabOps'
                    value={linkRole}
                    onChange={(e) => setLinkRole(e.target.value)}
                    className='border rounded px-2 py-1 text-xs bg-background'
                  >
                    <option value='RESEARCHER'>RESEARCHER</option>
                    <option value='STUDENT'>STUDENT</option>
                    <option value='ADMIN'>ADMIN</option>
                  </select>
                  <Button type='submit' size='sm'>
                    Tạo mã
                  </Button>
                </form>

                {generatedCodeInfo && (
                  <div className='p-2.5 rounded border bg-emerald-500/10 text-emerald-700 dark:text-emerald-400 font-mono'>
                    <div>
                      Mã liên kết cho @{generatedCodeInfo.username} ({generatedCodeInfo.role}):{' '}
                      <strong>{generatedCodeInfo.code}</strong>
                    </div>
                    <div className='text-xs mt-1'>{generatedCodeInfo.instruction}</div>
                  </div>
                )}

                <div className='space-y-1.5 pt-2'>
                  <div className='font-semibold'>Danh sách liên kết:</div>
                  {identityLinks.map((lk) => (
                    <div
                      key={lk.id}
                      className='p-2 rounded border flex items-center justify-between'
                    >
                      <div>
                        <span className='font-mono font-bold'>@{lk.username}</span> ({lk.role}) •
                        Zalo: <span className='font-mono'>{lk.zalo_user_id || 'Chờ xác nhận'}</span>
                        <Badge variant='outline' className='ml-1.5 text-xs'>
                          {lk.status}
                        </Badge>
                      </div>
                      {lk.status !== 'REVOKED' && (
                        <Button
                          size='sm'
                          variant='ghost'
                          className='h-6 px-2 text-destructive'
                          onClick={() => handleRevokeLink(lk.id)}
                        >
                          <IconTrash className='h-3.5 w-3.5' />
                        </Button>
                      )}
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            {/* Bot Config */}
            <Card>
              <CardHeader>
                <CardTitle className='text-sm font-semibold flex items-center gap-1.5'>
                  <IconSettings className='h-4 w-4' /> Cấu hình Bot &amp; AI Gateway
                </CardTitle>
              </CardHeader>
              <CardContent>
                <form onSubmit={handleSaveConfig} className='space-y-3 text-xs'>
                  {saveConfigSuccess && (
                    <div className='p-2 rounded bg-emerald-500/10 text-emerald-600 border border-emerald-500/20 flex items-center gap-1.5'>
                      <IconCheck className='h-4 w-4' /> Đã cập nhật cấu hình!
                    </div>
                  )}
                  <div className='space-y-1'>
                    <label htmlFor='zalo-bot-token' className='font-semibold'>
                      Zalo Bot Token (Hiện tại: {config?.zalo_token_masked})
                    </label>
                    <Input
                      id='zalo-bot-token'
                      type='password'
                      value={editToken}
                      onChange={(e) => setEditToken(e.target.value)}
                      placeholder='Để trống nếu giữ nguyên...'
                      className='text-xs font-mono'
                    />
                  </div>
                  <div className='space-y-1'>
                    <label htmlFor='zalo-allowlist' className='font-semibold'>
                      Allowlist dự phòng (Zalo User IDs)
                    </label>
                    <Input
                      id='zalo-allowlist'
                      value={editUsers}
                      onChange={(e) => setEditUsers(e.target.value)}
                      className='text-xs font-mono'
                    />
                  </div>
                  <div className='space-y-1'>
                    <label htmlFor='zalo-ai-model' className='font-semibold'>
                      AI Model (9Router)
                    </label>
                    <Input
                      id='zalo-ai-model'
                      value={editModel}
                      onChange={(e) => setEditModel(e.target.value)}
                      className='text-xs font-mono'
                    />
                  </div>
                  <Button type='submit' size='sm'>
                    Lưu cấu hình
                  </Button>
                </form>
              </CardContent>
            </Card>
          </div>

          {/* Notification Subscriptions */}
          <Card>
            <CardHeader className='pb-2'>
              <CardTitle className='text-sm font-semibold'>
                Cài đặt Nhận Thông báo Theo Tài khoản
              </CardTitle>
            </CardHeader>
            <CardContent className='space-y-2 text-xs'>
              {subscriptions.length === 0 ? (
                <p className='text-muted-foreground'>Chưa có người nhận nào được liên kết.</p>
              ) : (
                subscriptions.map((sub) => (
                  <div
                    key={sub.id}
                    className='p-2.5 rounded border flex flex-wrap items-center justify-between gap-2'
                  >
                    <div className='font-mono'>
                      <strong>@{sub.username}</strong> ({sub.role}) • Zalo: {sub.recipient_zalo_id}
                    </div>
                    <div className='flex flex-wrap gap-1.5'>
                      <Button
                        size='sm'
                        variant={sub.enabled ? 'default' : 'outline'}
                        className='h-6 text-xs'
                        onClick={() =>
                          handleToggleSub(sub.recipient_zalo_id, 'enabled', !sub.enabled)
                        }
                      >
                        {sub.enabled ? 'Enabled' : 'Disabled'}
                      </Button>
                      <Button
                        size='sm'
                        variant={sub.receive_p0 ? 'default' : 'outline'}
                        className='h-6 text-xs'
                        onClick={() =>
                          handleToggleSub(sub.recipient_zalo_id, 'receive_p0', !sub.receive_p0)
                        }
                      >
                        P0: {sub.receive_p0 ? 'ON' : 'OFF'}
                      </Button>
                      <Button
                        size='sm'
                        variant={sub.receive_daily_report ? 'default' : 'outline'}
                        className='h-6 text-xs'
                        onClick={() =>
                          handleToggleSub(
                            sub.recipient_zalo_id,
                            'receive_daily_report',
                            !sub.receive_daily_report
                          )
                        }
                      >
                        Daily: {sub.receive_daily_report ? 'ON' : 'OFF'}
                      </Button>
                      {sub.role === 'ADMIN' && (
                        <Button
                          size='sm'
                          variant={sub.receive_repo_alerts ? 'default' : 'outline'}
                          className='h-6 text-xs'
                          onClick={() =>
                            handleToggleSub(
                              sub.recipient_zalo_id,
                              'receive_repo_alerts',
                              !sub.receive_repo_alerts
                            )
                          }
                        >
                          Repo Alerts: {sub.receive_repo_alerts ? 'ON' : 'OFF'}
                        </Button>
                      )}
                    </div>
                  </div>
                ))
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* TAB 6: OUTBOX & TOOLS */}
        <TabsContent value='history' className='space-y-4 pt-3'>
          <div className='grid gap-4 md:grid-cols-2'>
            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>
                  Read-Only Tools &amp; Tool Audit
                </CardTitle>
              </CardHeader>
              <CardContent className='space-y-2 text-xs font-mono'>
                <div className='flex flex-wrap gap-1'>
                  {(tools?.read_only_tools || []).map((t: string) => (
                    <Badge key={t} variant='outline' className='text-xs'>
                      {t}
                    </Badge>
                  ))}
                </div>
                <div className='pt-2 space-y-1 max-h-56 overflow-y-auto'>
                  {(tools?.tool_audit || []).map((a) => (
                    <div key={a.id} className='p-1.5 rounded border flex justify-between'>
                      <span>
                        @{a.actor_username} → {a.tool_name}
                      </span>
                      <Badge variant='outline' className='text-xs'>
                        {a.status}
                      </Badge>
                    </div>
                  ))}
                </div>
              </CardContent>
            </Card>

            <Card>
              <CardHeader className='pb-2'>
                <CardTitle className='text-sm font-semibold'>
                  Notification Outbox &amp; Delivery Attempts
                </CardTitle>
              </CardHeader>
              <CardContent className='space-y-2 text-xs font-mono max-h-72 overflow-y-auto'>
                {(history?.notification_outbox || history?.outbox || []).map((m) => (
                  <div key={m.id} className='p-2 rounded border space-y-0.5'>
                    <div className='flex justify-between'>
                      <span className='font-bold'>{m.event_type || m.id}</span>
                      <Badge variant='outline' className='text-xs'>
                        {m.status}
                      </Badge>
                    </div>
                    <div className='text-muted-foreground'>
                      to={m.recipient_id} • {m.message_snippet}
                    </div>
                  </div>
                ))}
              </CardContent>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value='v4' className='space-y-4'>
          <AssistantV4Panel />
        </TabsContent>
      </Tabs>
    </div>
  );
}
