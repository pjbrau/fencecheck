package main

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

var capNames = []string{"CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL", "SETGID",
	"SETUID", "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW",
	"IPC_LOCK", "IPC_OWNER", "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN",
	"SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE",
	"AUDIT_CONTROL", "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND",
	"AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE"}

func capNumber(name string) (int, bool) {
	i := slices.Index(capNames, strings.TrimPrefix(strings.ToUpper(name), "CAP_"))
	return i, i >= 0
}

func status(s System) map[string]string {
	m := map[string]string{}
	b, err := os.ReadFile(filepath.Join(s.Proc, "status"))
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok {
			m[k] = strings.TrimSpace(v)
		}
	}
	return m
}

// capabilities covers every set, including the bounding set: what is left there
// can still be gained through a privileged binary.
func capabilities(st map[string]string, allowed []string) Result {
	r := Result{Rule: "process.capabilities"}
	var held uint64
	for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		v, err := strconv.ParseUint(st[k], 16, 64)
		if err != nil {
			r.Status, r.Detail = Unknown, "cannot read "+k
			return r
		}
		held |= v
	}
	for _, a := range allowed {
		n, _ := capNumber(a)
		held &^= 1 << n
	}
	var extra []string
	for i := 0; i < 64; i++ {
		if held&(1<<i) != 0 {
			if i < len(capNames) {
				extra = append(extra, capNames[i])
			} else {
				extra = append(extra, "number "+strconv.Itoa(i))
			}
		}
	}
	if len(extra) > 0 {
		r.Status, r.Detail = Fail, "also held: "+strings.Join(extra, ", ")
		return r
	}
	r.Status = Pass
	return r
}

func field(st map[string]string, key, want, rule, meaning string) Result {
	switch got, ok := st[key]; {
	case !ok:
		return Result{rule, Unknown, "the kernel does not report " + key}
	case got != want:
		return Result{rule, Fail, key + " is " + got + ", " + meaning}
	}
	return Result{Rule: rule, Status: Pass}
}

func checkProcess(p *Policy, s System) []Result {
	st := status(s)
	out := []Result{notChecked("process.root"), notChecked("process.capabilities"),
		notChecked("process.no_new_privileges"), notChecked("process.seccomp")}
	if p.Process.Root != nil {
		out[0] = Result{Rule: "process.root", Status: Pass, Detail: "user " + strconv.Itoa(s.Euid)}
		if s.Euid == 0 {
			out[0] = Result{"process.root", Fail, "running as user 0"}
		}
	}
	if p.Process.Capabilities != nil {
		out[1] = capabilities(st, *p.Process.Capabilities)
	}
	if p.Process.NoNewPrivileges != nil {
		out[2] = field(st, "NoNewPrivs", "1", "process.no_new_privileges", "want 1")
	}
	if p.Process.Seccomp != nil {
		out[3] = field(st, "Seccomp", "2", "process.seccomp", "want 2 (filtering)")
	}
	return out
}

type mount struct{ root, point, opts string }

func mounts(s System) ([]mount, error) {
	b, err := os.ReadFile(filepath.Join(s.Proc, "mountinfo"))
	if err != nil {
		return nil, err
	}
	var out []mount
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) > 6 {
			out = append(out, mount{f[3], f[4], f[5]})
		}
	}
	return out, nil
}

func checkFilesystem(p *Policy, s System) []Result {
	ms, merr := mounts(s)
	ro := notChecked("filesystem.root_readonly")
	if p.Filesystem.RootReadonly != nil {
		ro.Status, ro.Detail = Unknown, "cannot find the mount for /"
		for _, m := range ms { // the last mount on / is the visible one
			if m.point != "/" {
				continue
			}
			if slices.Contains(strings.Split(m.opts, ","), "ro") {
				ro.Status, ro.Detail = Pass, "/ only; other mounts are not checked"
			} else {
				ro.Status, ro.Detail = Fail, "/ is writable"
			}
		}
	}
	sock := notChecked("filesystem.docker_socket")
	if p.Filesystem.DockerSocket != nil {
		sock = dockerSocket(s, ms, merr)
	}
	return []Result{ro, sock}
}

func dockerSocket(s System, ms []mount, merr error) Result {
	rule := "filesystem.docker_socket"
	for _, path := range s.Sockets {
		_, err := os.Stat(path)
		if err == nil {
			return Result{rule, Fail, path + " exists"}
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return Result{rule, Unknown, err.Error()}
		}
	}
	for _, m := range ms {
		if strings.HasSuffix(m.root, "docker.sock") || strings.HasSuffix(m.point, "docker.sock") {
			return Result{rule, Fail, "a Docker socket is mounted at " + m.point}
		}
	}
	if merr != nil {
		return Result{rule, Unknown, "cannot read the mount list"}
	}
	for _, kv := range s.Environ {
		if strings.HasPrefix(kv, "DOCKER_HOST=") {
			return Result{rule, Unknown, "DOCKER_HOST is set; the daemon it names is not checked"}
		}
	}
	return Result{Rule: rule, Status: Pass, Detail: "no socket at the usual paths or in the mount list"}
}

// checkEnv looks at names only. Values are never read into the report.
func checkEnv(p *Policy, s System) Result {
	rule := "env.forbid"
	if len(p.Env.Forbid) == 0 {
		return notChecked(rule)
	}
	var found []string
	for _, kv := range s.Environ {
		name, _, _ := strings.Cut(kv, "=")
		for _, pat := range p.Env.Forbid {
			if ok, _ := path.Match(strings.ToUpper(pat), strings.ToUpper(name)); ok {
				found = append(found, name)
				break
			}
		}
	}
	if len(found) > 0 {
		sort.Strings(found)
		return Result{rule, Fail, "present: " + strings.Join(found, ", ")}
	}
	return Result{Rule: rule, Status: Pass}
}
