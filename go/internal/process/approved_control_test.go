package process

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestApprovedControlRejectsChangedIdentity(t *testing.T) {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	identity := ApprovedIdentity{HostID: "track", PID: 42, StartTimeTicks: 123, BootID: strings.TrimSpace(string(boot)), UID: 1001, Owner: "student", ContainerID: "host", Command: "sleep 60"}
	for _, field := range []string{"boot", "owner", "command", "uid", "tree"} {
		t.Run(field, func(t *testing.T) {
			b := newFakeProcBackend()
			b.procs[42] = &LiveProcInfo{PID: 42, PPID: 20, UID: 1001, User: "student", Name: "sleep", CommandLine: "sleep 60", StartTimeTicks: 123}
			c := NewControllerWithBackend(nil, "track", b)
			expected := identity
			tree := false
			switch field {
			case "boot":
				expected.BootID = "old"
			case "owner":
				expected.Owner = "other"
			case "command":
				expected.Command = "python train.py"
			case "uid":
				expected.UID = 1002
			case "tree":
				tree = true
			}
			_, err := c.ControlApproved("track:host:42:123", expected, false, 1, tree)
			if err == nil {
				t.Fatal("expected denial")
			}
			if len(b.signalCalls) != 0 {
				t.Fatal("signaled a changed/prohibited target")
			}
		})
	}
}

func TestApprovedControlSignalsExactlyOnePID(t *testing.T) {
	boot, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	b := newFakeProcBackend()
	b.procs[42] = &LiveProcInfo{PID: 42, PPID: 20, UID: 1001, User: "student", Name: "sleep", CommandLine: "sleep 60", StartTimeTicks: 123}
	b.children[42] = []*LiveProcInfo{{PID: 43, UID: 1001, User: "student", StartTimeTicks: 124}}
	c := NewControllerWithBackend(nil, "track", b)
	res, err := c.ControlApproved("track:host:42:123", ApprovedIdentity{HostID: "track", PID: 42, StartTimeTicks: 123, BootID: strings.TrimSpace(string(boot)), UID: 1001, Owner: "student", ContainerID: "host", Command: "sleep 60"}, false, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if res.Verification != "VERIFIED" || len(b.signalCalls) != 1 || b.signalCalls[0] != 42 {
		t.Fatalf("unexpected result %#v %#v", res, b.signalCalls)
	}
}

func TestApprovedControlHarmlessSubprocess(t *testing.T) {
	if os.Getuid() < 1000 {
		t.Skip("requires an ordinary member UID")
	}
	child := exec.Command("/bin/sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	live, err := readLiveProc(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	cid := live.ContainerID
	if cid == "" {
		cid = "host"
	}
	identity := ApprovedIdentity{HostID: "isolated-test", PID: live.PID, StartTimeTicks: live.StartTimeTicks, BootID: strings.TrimSpace(string(boot)), UID: live.UID, Owner: live.User, ContainerID: cid, Command: live.CommandLine}
	ctrl := NewControllerWithBackend(nil, "isolated-test", osProcessBackend{})
	result, err := ctrl.ControlApproved(BuildRef("isolated-test", live.ContainerID, live.PID, live.StartTimeTicks), identity, false, 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if result.Verification != "VERIFIED" || result.Action != "SIGTERM" || len(result.PIDsSignaled) != 1 || result.PIDsSignaled[0] != child.Process.Pid {
		t.Fatalf("unexpected verification: %#v", result)
	}
}

func TestApprovedControlSoftwareNamesAndProtectionPolicy(t *testing.T) {
	bootBytes, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	boot := strings.TrimSpace(string(bootBytes))

	// Verified member workloads (uid >= 1000) must NOT be rejected merely for software name or 'train' keyword
	for i, tc := range []struct {
		name string
		cmd  string
	}{
		{name: "python3", cmd: "python3 train.py --epochs 10"},
		{name: "ollama", cmd: "ollama serve"},
		{name: "bash", cmd: "bash run_worker.sh"},
		{name: "node", cmd: "node server.js"},
	} {
		pid := 300 + i
		b := newFakeProcBackend()
		b.procs[pid] = &LiveProcInfo{PID: pid, PPID: 20, UID: 1001, User: "vinhnv", Name: tc.name, CommandLine: tc.cmd, StartTimeTicks: 500}
		c := NewControllerWithBackend(nil, "track", b)
		id := ApprovedIdentity{HostID: "track", PID: pid, StartTimeTicks: 500, BootID: boot, UID: 1001, Owner: "vinhnv", ContainerID: "host", Command: tc.cmd}
		ref := BuildRef("track", "", pid, 500)
		res, err := c.ControlApproved(ref, id, false, 1, false)
		if err != nil || res.Verification != "VERIFIED" {
			t.Fatalf("expected member %q to succeed, got err=%v res=%#v", tc.cmd, err, res)
		}
	}

	// System service UIDs and core LabOps daemons remain strictly denied
	for i, tc := range []struct {
		uid  int
		user string
		name string
		cmd  string
	}{
		{uid: 0, user: "root", name: "sshd", cmd: "sshd -D"},
		{uid: 115, user: "ollama", name: "ollama", cmd: "ollama serve"},
		{uid: 1001, user: "labops", name: "labops-agent", cmd: "labops-agent --port 8090"},
	} {
		pid := 400 + i
		b := newFakeProcBackend()
		b.procs[pid] = &LiveProcInfo{PID: pid, PPID: 20, UID: tc.uid, User: tc.user, Name: tc.name, CommandLine: tc.cmd, StartTimeTicks: 600}
		c := NewControllerWithBackend(nil, "track", b)
		id := ApprovedIdentity{HostID: "track", PID: pid, StartTimeTicks: 600, BootID: boot, UID: tc.uid, Owner: tc.user, ContainerID: "host", Command: tc.cmd}
		ref := BuildRef("track", "", pid, 600)
		_, err := c.ControlApproved(ref, id, false, 1, false)
		if err == nil || !strings.Contains(err.Error(), "PROTECTED_PROCESS_DENIED") {
			t.Fatalf("expected PROTECTED_PROCESS_DENIED for %q (uid=%d), got %v", tc.cmd, tc.uid, err)
		}
	}
}
