#!/usr/bin/env bash
set -euo pipefail

# LabOps V5.1 — Option 1 Staging Systemd & Dedicated-UID Installer (`labops-ai`)
# Must be executed once by an authorized administrator with `sudo`:
#   sudo bash backend/scripts/install_zeroclaw_staging_systemd.sh
#
# Safety guarantees:
# - NEVER modifies `/etc/sudoers`, `.env.local`, `backend/data/labops_v2.sqlite3`,
#   network/WireGuard/firewall/SSH, Docker workspaces, or GPU workloads.
# - Verifies pinned ZeroClaw v0.9.0 SHA-256 before installation.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
STAGE_BIN="${ZEROCLAW_STAGE_BIN:-/tmp/zeroclaw-v0.9.0-stage/zeroclaw}"
EXPECTED_BIN_SHA256="1d24b201523d09ab43f2f4a2723e4ae7edcf0eb85a1790d285ede3322bf0e760"

OPT_DIR="/opt/labops/zeroclaw/v0.9.0"
ETC_DIR="/etc/labops/zeroclaw"
VAR_BASE_DIR="/var/lib/labops-zeroclaw"
VAR_WS_DIR="${VAR_BASE_DIR}/workspace"
VAR_DATA_DIR="${VAR_BASE_DIR}/data"
VAR_SHARED_DIR="${VAR_BASE_DIR}/shared"
RUN_DIR="/run/labops-zeroclaw"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "ERROR: Run with sudo: sudo bash $0" >&2
  exit 1
fi

if [[ ! -f "${STAGE_BIN}" ]]; then
  echo "ERROR: Staged verified binary not found at ${STAGE_BIN}" >&2
  exit 1
fi

ACTUAL_SHA="$(sha256sum "${STAGE_BIN}" | awk '{print $1}')"
if [[ "${ACTUAL_SHA}" != "${EXPECTED_BIN_SHA256}" ]]; then
  echo "ERROR: SHA-256 mismatch for ${STAGE_BIN}: expected ${EXPECTED_BIN_SHA256}, got ${ACTUAL_SHA}" >&2
  exit 1
fi

# 1. Create dedicated unprivileged system identity (no sudo, no docker, nologin shell)
if ! getent group labops-ai >/dev/null 2>&1; then
  groupadd --system labops-ai
fi
if ! id -u labops-ai >/dev/null 2>&1; then
  useradd --system \
    --gid labops-ai \
    --no-create-home \
    --shell /usr/sbin/nologin \
    --home-dir "${VAR_WS_DIR}" \
    labops-ai
fi

# Ensure labops-ai has NO docker/sudo supplementary groups
gpasswd -d labops-ai docker 2>/dev/null || true
gpasswd -d labops-ai sudo 2>/dev/null || true

# 2. Provision least-privilege directories and files
mkdir -p "${OPT_DIR}" "${ETC_DIR}" "${VAR_WS_DIR}" "${VAR_DATA_DIR}" "${VAR_SHARED_DIR}" "${RUN_DIR}"

# Ensure parent directories allow non-root `labops-ai` traversal (`o+x`) without exposing listings/secrets
chmod 0755 /opt/labops /opt/labops/zeroclaw "${OPT_DIR}"
chmod 0751 /etc/labops

install -o root -g root -m 0755 "${STAGE_BIN}" "${OPT_DIR}/zeroclaw"
install -o root -g root -m 0755 "${REPO_ROOT}/backend/scripts/labops_mcp_proxy.py" "${OPT_DIR}/labops-mcp-proxy.py"
install -o root -g labops-ai -m 0750 -d "${ETC_DIR}"
install -o root -g labops-ai -m 0644 "${REPO_ROOT}/docs/zeroclaw-v5.1/templates/PERSONA.md" "${ETC_DIR}/PERSONA.md"

chown labops-ai:labops-ai "${VAR_BASE_DIR}" "${VAR_WS_DIR}" "${VAR_DATA_DIR}" "${VAR_SHARED_DIR}"
chmod 0750 "${VAR_BASE_DIR}"
chmod 0700 "${VAR_WS_DIR}" "${VAR_DATA_DIR}" "${VAR_SHARED_DIR}"
install -o root -g labops-ai -m 0644 "${REPO_ROOT}/docs/zeroclaw-v5.1/templates/PERSONA.md" "${VAR_WS_DIR}/AGENTS.md"
install -o root -g labops-ai -m 0644 "${REPO_ROOT}/docs/zeroclaw-v5.1/templates/PERSONA.md" "${VAR_WS_DIR}/SOUL.md"

# ZeroClaw v0.9.0 writes lifecycle lock, SQLite session state, and shared state under <config_dir>/{data,shared}.
# Symlink them into /var/lib/labops-zeroclaw while keeping /etc/labops/zeroclaw/config.toml read-only (`0640 root:labops-ai`).
for sub in data shared; do
  target_dir="${VAR_BASE_DIR}/${sub}"
  link_path="${ETC_DIR}/${sub}"
  if [[ -d "${link_path}" && ! -L "${link_path}" ]]; then
    rmdir "${link_path}" 2>/dev/null || mv "${link_path}" "${target_dir}.bak.$(date +%s)"
  fi
  ln -sfn "${target_dir}" "${link_path}"
done

# /run/labops-zeroclaw holds ACP socket & backend-managed active_run.json (owned by aiot-ws1:labops-ai 0750)
BACKEND_USER="${LABOPS_BACKEND_USER:-aiot-ws1}"
chown "${BACKEND_USER}:labops-ai" "${RUN_DIR}"
chmod 0750 "${RUN_DIR}"
install -o root -g root -m 0644 /dev/stdin /etc/tmpfiles.d/labops-zeroclaw.conf <<EOF
d ${RUN_DIR} 0750 ${BACKEND_USER} labops-ai -
EOF
systemd-tmpfiles --create /etc/tmpfiles.d/labops-zeroclaw.conf

# Install config.toml with mode 0640 (root:labops-ai); inject ROUTER_API_KEY from .env.local without printing secrets
umask 0137
cp "${REPO_ROOT}/config/zeroclaw_v5_1.example.toml" "${ETC_DIR}/config.toml"
if [[ -f "${REPO_ROOT}/.env.local" ]]; then
  KEY_VAL="$(sed -n 's/^ROUTER_API_KEY=//p' "${REPO_ROOT}/.env.local" | head -n 1 | tr -d '\"'\''\r')"
  if [[ -n "${KEY_VAL}" ]]; then
    python3 - "${ETC_DIR}/config.toml" "${KEY_VAL}" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
k = sys.argv[2]
txt = p.read_text(encoding="utf-8")
txt = txt.replace('uri = "http://127.0.0.1:20128/v1"', f'uri = "http://127.0.0.1:20128/v1"\napi_key = "{k}"', 1)
p.write_text(txt, encoding="utf-8")
PY
  fi
fi
chown root:labops-ai "${ETC_DIR}/config.toml"
chmod 0640 "${ETC_DIR}/config.toml"
umask 0022

# 3. Validate config with ZeroClaw binary running AS labops-ai before enabling units
runuser -u labops-ai -- env CUDA_VISIBLE_DEVICES="" HOME="${VAR_WS_DIR}" \
  "${OPT_DIR}/zeroclaw" --config-dir "${ETC_DIR}" security status --agent labops_ops >/dev/null

# 4. Install and verify staging systemd socket + instantiated template service
install -o root -g root -m 0644 "${REPO_ROOT}/config/systemd/labops-zeroclaw-acp.socket" /etc/systemd/system/labops-zeroclaw-acp.socket
install -o root -g root -m 0644 "${REPO_ROOT}/config/systemd/labops-zeroclaw-acp@.service" /etc/systemd/system/labops-zeroclaw-acp@.service

systemd-analyze verify /etc/systemd/system/labops-zeroclaw-acp.socket /etc/systemd/system/labops-zeroclaw-acp@.service
systemctl daemon-reload
systemctl enable --now labops-zeroclaw-acp.socket
systemctl status labops-zeroclaw-acp.socket --no-pager

echo "STAGING_SYSTEMD_INSTALL_OK"
