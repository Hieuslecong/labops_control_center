package process

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"syscall"
)

// ApprovedIdentity pins the exact snapshot presented for Dashboard approval.
type ApprovedIdentity struct {
	HostID         string `json:"host_id"`
	PID            int    `json:"pid"`
	StartTimeTicks uint64 `json:"expected_start_ticks"`
	BootID         string `json:"expected_boot_id"`
	UID            int    `json:"expected_uid"`
	ContainerID    string `json:"expected_container_id"`
	Owner          string `json:"owner"`
	Command        string `json:"command"`
}

func (a ApprovedIdentity) validate(live *LiveProcInfo, ref *ProcessRefStruct) error {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil || a.BootID == "" || strings.TrimSpace(string(boot)) != a.BootID {
		return fmt.Errorf("IDENTITY_CHANGED: boot identity unavailable or changed")
	}
	cid := live.ContainerID
	if cid == "" {
		cid = "host"
	}
	if a.HostID == "" || a.HostID != ref.ServerID || a.PID != live.PID || a.StartTimeTicks == 0 || a.StartTimeTicks != live.StartTimeTicks || a.UID != live.UID || a.Owner == "" || a.Owner != live.User || a.ContainerID != cid || a.Command == "" || a.Command != live.CommandLine {
		return fmt.Errorf("IDENTITY_CHANGED: approved host/PID/start/owner/container/command no longer matches")
	}
	if live.UID < 1000 {
		return fmt.Errorf("PROTECTED_PROCESS_DENIED: system/service owner")
	}
	cmd := strings.ToLower(strings.TrimSpace(live.Name + " " + live.CommandLine))
	// Core LabOps & infrastructure daemons must never be stopped through this admin assistant capability.
	for _, kw := range []string{"zalo", "9router", "labops-agent", "labops-gateway", "labops_service", "labops server", "app.main", "sshd", "postgres", "sqlite", "mysqld", "mongod", "redis-server", "uvicorn app.main", "next-server", "dockerd", "containerd", "wg-quick", "wireguard", "cloudflared", "bluegreen", "beszel"} {
		if strings.Contains(cmd, kw) {
			return fmt.Errorf("PROTECTED_PROCESS_DENIED: protected infrastructure service %s", kw)
		}
	}
	return nil
}

// ControlApproved never expands the target or escalates TERM to KILL.
func (ctrl *Controller) ControlApproved(ref string, identity ApprovedIdentity, force bool, timeoutSec int, tree bool) (*ControlResult, error) {
	if tree {
		return nil, fmt.Errorf("PROCESS_TREE_DENIED: only one approved PID may be signaled")
	}
	if timeoutSec < 1 || timeoutSec > 300 {
		return nil, fmt.Errorf("INVALID_TIMEOUT")
	}
	sig, name := syscall.SIGTERM, "SIGTERM"
	if force {
		sig, name = syscall.SIGKILL, "SIGKILL"
	}
	return ctrl.executeControl(ref, "admin", true, sig, name, timeoutSec, false, &identity)
}

// Holding a pidfd pins the actual kernel task while its complete approved identity is checked.
// Unsupported pidfd kernels fail closed rather than using a racy numeric-PID fallback.
func (osProcessBackend) SendApprovedSignal(identity ApprovedIdentity, ref *ProcessRefStruct, sig syscall.Signal) error {
	fd, err := unix.PidfdOpen(identity.PID, 0)
	if err != nil {
		return fmt.Errorf("PIDFD_REQUIRED: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	live, err := readLiveProc(identity.PID)
	if err != nil {
		return fmt.Errorf("PROCESS_NOT_FOUND: %w", err)
	}
	if err = identity.validate(live, ref); err != nil {
		return err
	}
	if err = CheckSafeGuard(live.toProcessInfo()); err != nil {
		return fmt.Errorf("PROTECTED_PROCESS_DENIED: %w", err)
	}
	if err = unix.PidfdSendSignal(fd, sig, nil, 0); err != nil {
		return fmt.Errorf("SIGNAL_FAILED: %w", err)
	}
	return nil
}
