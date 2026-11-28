import { LabMember, WireGuardDevice } from '@/types/labops';

export function getMemberWireGuardStatus(member: LabMember, devices: WireGuardDevice[]): string {
  const active = devices.some(
    (d) =>
      d.enabled && d.status !== 'PENDING_PROVISIONING' && !d.deviceId.startsWith('dev-pending-')
  );
  if (active) {
    return 'ACTIVE';
  }
  if (
    devices.some(
      (d) => d.status === 'PENDING_PROVISIONING' || d.deviceId.startsWith('dev-pending-')
    ) ||
    member.wireguard?.status === 'PENDING_PROVISIONING'
  ) {
    return 'PENDING_PROVISIONING';
  }
  return devices[0]?.status || member.wireguard?.status || 'NOT_CONFIGURED';
}

export function normalizeWireGuardDeviceList(rawDevices: unknown[]): WireGuardDevice[] {
  return rawDevices.map((item: unknown) => {
    const d = (item && typeof item === 'object' ? item : {}) as Record<string, unknown>;
    const enabled = d.enabled !== false;
    return {
      deviceId: String(d.device_id || d.deviceId || d.id || ''),
      id: String(d.id || d.device_id || ''),
      name: String(d.name || 'Thiết bị VPN'),
      clientIp: String(d.address || d.clientIp || d.vpn_ip || ''),
      publicKey: String(d.public_key || d.publicKey || ''),
      allowedSubnets: String(d.allowed_subnets || d.allowedSubnets || ''),
      status: String(d.status || (enabled ? 'ACTIVE' : 'DISABLED')) as WireGuardDevice['status'],
      enabled,
      lastHandshake: (d.last_handshake || d.lastHandshake || null) as string | number | null,
      transferRx: Number(d.transfer_rx || d.transferRx || 0),
      transferTx: Number(d.transfer_tx || d.transferTx || 0)
    };
  });
}

function normalizeDeviceNameKey(name: string, unameLower: string): string {
  const escaped = unameLower.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return name
    .toLowerCase()
    .replace(unameLower ? new RegExp(`^${escaped}-`) : /^$/, '')
    .trim();
}

function scoreDevice(d: WireGuardDevice, preferredIp: string): number {
  let score = 0;
  if (preferredIp && d.clientIp === preferredIp) score += 100;
  const hasHandshake = Boolean(d.lastHandshake) && String(d.lastHandshake) !== '0';
  if (hasHandshake) score += 40;
  const statusUpper = String(d.status || '').toUpperCase();
  if ((statusUpper === 'ACTIVE' || statusUpper === 'HANDSHAKE_VERIFIED') && d.enabled) {
    score += 20;
  }
  if (!d.deviceId.startsWith('dev-pending-') && statusUpper !== 'PENDING_PROVISIONING') {
    score += 10;
  }
  return score;
}

export function mergeMemberWireGuardDevices(
  rawDevices: unknown[],
  member?: Pick<LabMember, 'username' | 'wireguard'>
): WireGuardDevice[] {
  const unameLower = String(member?.username || '')
    .trim()
    .toLowerCase();
  const preferredIp = String(member?.wireguard?.clientIp || '').trim();
  const normalized = normalizeWireGuardDeviceList(rawDevices);
  const hasReal = normalized.some(
    (d) => !d.deviceId.startsWith('dev-pending-') && d.status !== 'PENDING_PROVISIONING'
  );
  const candidates = hasReal
    ? normalized.filter(
        (d) => !d.deviceId.startsWith('dev-pending-') && d.status !== 'PENDING_PROVISIONING'
      )
    : normalized;

  // Pass 1: Deduplicate identical WireGuard public keys across batch & embedded member sources.
  const byPublicKey = new Map<string, WireGuardDevice>();
  for (const dev of candidates) {
    const pkKey = dev.publicKey
      ? `pk:${dev.publicKey}`
      : `id:${dev.deviceId || dev.clientIp || dev.name}`;
    const prev = byPublicKey.get(pkKey);
    if (!prev || scoreDevice(dev, preferredIp) > scoreDevice(prev, preferredIp)) {
      byPublicKey.set(pkKey, dev);
    }
  }

  // Pass 2: Collapse stale duplicate peers sharing the exact same normalized device name (keep highest-scoring active/preferred peer).
  const byNormalizedName = new Map<string, WireGuardDevice>();
  for (const dev of byPublicKey.values()) {
    const cleanName = normalizeDeviceNameKey(dev.name, unameLower);
    const nameKey = cleanName
      ? `name:${cleanName}`
      : `id:${dev.deviceId || dev.clientIp || dev.publicKey}`;
    const prev = byNormalizedName.get(nameKey);
    if (!prev || scoreDevice(dev, preferredIp) > scoreDevice(prev, preferredIp)) {
      byNormalizedName.set(nameKey, dev);
    }
  }

  return Array.from(byNormalizedName.values());
}
