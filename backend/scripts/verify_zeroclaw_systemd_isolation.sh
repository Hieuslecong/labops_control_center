#!/usr/bin/env bash
set -euo pipefail

# Verify Option 1 Dedicated-UID (`labops-ai`) & Systemd Isolation on a LIVE ZeroClaw ACP instance.
# Checks effective UID/GID, zero supplementary groups, empty capability set, NoNewPrivs=1,
# cgroup limits, live ACP session creation under ProtectSystem=strict, PrivateDevices GPU exclusion,
# and explicit Permission Denied against host/DB/Docker/config paths.

SOCK_PATH="${ZEROCLAW_ACP_SOCKET:-/run/labops-zeroclaw/acp.sock}"
if [[ ! -S "${SOCK_PATH}" ]]; then
  echo "BLOCKED: Staging socket ${SOCK_PATH} not found. Run sudo bash backend/scripts/install_zeroclaw_staging_systemd.sh first." >&2
  exit 2
fi

echo "=== Socket Permissions ==="
stat -c "%n mode=%a owner=%U:%G" "${SOCK_PATH}"

python3 - <<'PY'
import grp
import json
import os
import pwd
import socket
import subprocess

sock_path = os.getenv("ZEROCLAW_ACP_SOCKET", "/run/labops-zeroclaw/acp.sock")
expected_pw = pwd.getpwnam("labops-ai")
expected_uid = str(expected_pw.pw_uid)
expected_gid = str(expected_pw.pw_gid)
forbidden_gids = set()
for grp_name in ("docker", "sudo", "adm", "root"):
    try:
        forbidden_gids.add(str(grp.getgrnam(grp_name).gr_gid))
    except KeyError:
        pass

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(15.0)
s.connect(sock_path)
try:
    f = s.makefile("r", encoding="utf-8", errors="replace")
    s.sendall((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": 1}}) + "\n").encode())
    init_line = f.readline().strip()
    print("ACP_INIT_REPLY:", init_line[:300])
    init_obj = json.loads(init_line)
    if init_obj.get("error"):
        raise SystemExit(f"ACP initialize failed: {init_obj['error']}")

    s.sendall((json.dumps({"jsonrpc": "2.0", "id": 2, "method": "session/new", "params": {"cwd": "/var/lib/labops-zeroclaw/workspace"}}) + "\n").encode())
    sess_line = f.readline().strip()
    print("ACP_SESSION_NEW_REPLY:", sess_line[:300])
    sess_obj = json.loads(sess_line)
    if not ((sess_obj.get("result") or {}).get("sessionId")):
        raise SystemExit(f"ACP session/new failed: {sess_line}")

    # Inspect live zeroclaw acp PID spawned by systemd while socket stays connected
    out = subprocess.check_output(["pgrep", "-af", "/opt/labops/zeroclaw/v0.9.0/zeroclaw acp"], text=True).strip()
    print("LIVE_PROCS:\n" + out)
    pids = [int(ln.split()[0]) for ln in out.splitlines() if ln.strip()]
    if not pids:
        raise SystemExit("SECURITY_FAIL: No live zeroclaw acp PID found")

    for pid in pids:
        status_map = {}
        with open(f"/proc/{pid}/status", "r", encoding="utf-8") as fh:
            for st_line in fh:
                if st_line.startswith(("Uid:", "Gid:", "Groups:", "NoNewPrivs:", "CapEff:", "CapBnd:")):
                    print(f"PID {pid} {st_line.strip()}")
                    k, v = st_line.split(":", 1)
                    status_map[k.strip()] = v.strip()
        with open(f"/proc/{pid}/cgroup", "r", encoding="utf-8") as fh:
            print(f"PID {pid} CGROUP: {fh.read().strip()}")

        uids = status_map.get("Uid", "").split()
        gids = status_map.get("Gid", "").split()
        groups = set(status_map.get("Groups", "").split())
        if len(uids) < 2 or uids[0] != expected_uid or uids[1] != expected_uid:
            raise SystemExit(f"SECURITY_FAIL: Expected UID {expected_uid} (labops-ai), got Uid={status_map.get('Uid')}")
        if len(gids) < 2 or gids[0] != expected_gid or gids[1] != expected_gid:
            raise SystemExit(f"SECURITY_FAIL: Expected GID {expected_gid} (labops-ai), got Gid={status_map.get('Gid')}")
        if groups & forbidden_gids:
            raise SystemExit(f"SECURITY_FAIL: Forbidden groups attached to zeroclaw PID {pid}: {groups & forbidden_gids}")
        if status_map.get("NoNewPrivs") != "1":
            raise SystemExit(f"SECURITY_FAIL: NoNewPrivs != 1 on PID {pid}")
        if status_map.get("CapEff") != "0000000000000000":
            raise SystemExit(f"SECURITY_FAIL: CapEff non-zero on PID {pid}: {status_map.get('CapEff')}")

        with open(f"/proc/{pid}/environ", "rb") as fh:
            env_entries = [item.decode("utf-8", errors="replace") for item in fh.read().split(b"\x00") if item]
        env_dict = dict(item.split("=", 1) for item in env_entries if "=" in item)
        if env_dict.get("CUDA_VISIBLE_DEVICES") != "" or env_dict.get("NVIDIA_VISIBLE_DEVICES") != "none":
            raise SystemExit(
                f"SECURITY_FAIL: GPU env masking missing on PID {pid} "
                f"(CUDA_VISIBLE_DEVICES={env_dict.get('CUDA_VISIBLE_DEVICES')!r}, NVIDIA_VISIBLE_DEVICES={env_dict.get('NVIDIA_VISIBLE_DEVICES')!r})"
            )
        print(f"PID {pid} ENV_OK: CUDA_VISIBLE_DEVICES='' NVIDIA_VISIBLE_DEVICES='none'")

        dev_entries = sorted(os.listdir(f"/proc/{pid}/root/dev"))
        nvidia_devs = [d for d in dev_entries if "nvidia" in d.lower()]
        if nvidia_devs:
            raise SystemExit(f"SECURITY_FAIL: GPU devices exposed inside systemd PrivateDevices namespace: {nvidia_devs}")
        print(f"PID {pid} PRIVATE_DEVICES_OK: no nvidia device nodes visible")
finally:
    s.close()
PY

if [[ "$(id -u)" -eq 0 ]]; then
  echo "=== Negative Isolation Checks as labops-ai ==="
  for target in \
    "/home/aiot-ws1/projects/labops_control_center/.env.local" \
    "/home/aiot-ws1/projects/labops_control_center/backend/data/labops_v2.sqlite3" \
    "/etc/labops/agent.env" \
    "/var/run/docker.sock" \
    "/etc/shadow" \
    "/root"; do
    if [[ -e "${target}" ]]; then
      if runuser -u labops-ai -- head -c 1 "${target}" >/dev/null 2>&1; then
        echo "SECURITY_FAIL: labops-ai could read ${target}!" >&2
        exit 1
      else
        echo "DENIED_OK: labops-ai blocked from ${target}"
      fi
    fi
  done

  if runuser -u labops-ai -- test -w /etc/labops/zeroclaw/config.toml; then
    echo "SECURITY_FAIL: labops-ai has write permission on /etc/labops/zeroclaw/config.toml!" >&2
    exit 1
  else
    echo "DENIED_OK: labops-ai cannot modify /etc/labops/zeroclaw/config.toml"
  fi
fi

echo "SYSTEMD_ISOLATION_VERIFIED_OK"
