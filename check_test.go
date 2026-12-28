package main

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestPolicyRejectsWhatItWouldNotCheck(t *testing.T) {
	for name, y := range map[string]string{
		"typo":            "version: 1\nnetwrok: {direct_internet: blocked}",
		"empty value":     "version: 1\nprocess:\n  capabilities:",
		"empty section":   "version: 1\nnetwork:",
		"permissive":      "version: 1\nprocess: {root: true}",
		"other value":     "version: 1\nnetwork: {direct_internet: allowed}",
		"no version":      "process: {root: false}",
		"bad capability":  "version: 1\nprocess: {capabilities: [EVERYTHING]}",
		"http deny":       "version: 1\nnetwork: {proxy: {url: 'http://p:1', deny: ['http://x.test']}}",
		"two documents":   "version: 1\n---\nversion: 1",
		"bad env pattern": "version: 1\nenv: {forbid: ['[']}",
	} {
		if _, err := ParsePolicy([]byte(y)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestDirectOnlyPassesOnClearBlocks(t *testing.T) {
	for _, tc := range []struct {
		err           error
		timeoutBlocks bool
		want          Status
	}{
		{syscall.ENETUNREACH, false, Pass},
		{syscall.ECONNREFUSED, false, Unknown},
		{timeoutErr{}, false, Unknown},
		{timeoutErr{}, true, Pass},
		{nil, false, Fail},
	} {
		s := System{Timeout: time.Second, Dial: func(context.Context, string, string) (net.Conn, error) {
			if tc.err != nil {
				return nil, &net.OpError{Op: "dial", Err: tc.err}
			}
			a, _ := net.Pipe()
			return a, nil
		}}
		if got, d := direct(s, []string{"192.0.2.1:443"}, tc.timeoutBlocks); got != tc.want {
			t.Errorf("%v: %s (%s), want %s", tc.err, got, d, tc.want)
		}
	}
}

// proxy answers by target; everything not reached through it is unreachable.
func proxy(t *testing.T, answers map[string]string) System {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				c.Write([]byte("HTTP/1.1 " + answers[r.Host] + "\r\nContent-Length: 0\r\n\r\n"))
			}()
		}
	}()
	return System{Timeout: time.Second, Dial: func(ctx context.Context, n, addr string) (net.Conn, error) {
		if addr != "proxy.test:3128" {
			return nil, &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}
		}
		return (&net.Dialer{}).DialContext(ctx, n, l.Addr().String())
	}}
}

const netPolicy = `version: 1
network:
  direct_internet: blocked
  cloud_metadata: blocked
  proxy: {url: "http://proxy.test:3128", allow: ["https://ok.test"], deny: ["https://no.test"]}`

func statuses(t *testing.T, answers map[string]string) map[string]Status {
	p, err := ParsePolicy([]byte(netPolicy))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]Status{}
	for _, r := range checkNetwork(p, proxy(t, answers)) {
		m[r.Rule] = r.Status
	}
	return m
}

func TestNetworkThroughProxy(t *testing.T) {
	const refused = "403 Forbidden\r\nX-Squid-Error: ERR_ACCESS_DENIED 0"
	for _, tc := range []struct {
		name                              string
		ok, no, meta                      string
		internet, metadata, allowed, deny Status
	}{
		{"good", "200 OK", "403 Forbidden", refused, Pass, Pass, Pass, Pass},
		{"open proxy", "200 OK", "200 OK", "200 OK", Pass, Fail, Pass, Fail},
		{"403 from elsewhere", "200 OK", "403 Forbidden", "403 Forbidden", Pass, Unknown, Pass, Pass},
		{"proxy cannot connect", "200 OK", "503 Unavailable", "503 Unavailable", Pass, Unknown, Pass, Unknown},
		{"control fails", "503 Unavailable", "403 Forbidden", refused, Unknown, Unknown, Fail, Pass},
	} {
		got := statuses(t, map[string]string{"ok.test:443": tc.ok, "no.test:443": tc.no, "169.254.169.254": tc.meta})
		want := map[string]Status{"network.direct_internet": tc.internet, "network.cloud_metadata": tc.metadata,
			"network.proxy.allow": tc.allowed, "network.proxy.deny": tc.deny}
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: %s = %s, want %s", tc.name, k, got[k], v)
			}
		}
	}
}

func TestProcessFilesystemEnv(t *testing.T) {
	p, err := ParsePolicy([]byte(`version: 1
process: {root: false, capabilities: [NET_BIND_SERVICE], no_new_privileges: true, seccomp: filtering}
filesystem: {root_readonly: true, docker_socket: absent}
env: {forbid: ["*_token"]}`))
	if err != nil {
		t.Fatal(err)
	}
	run := func(caps, mountOpts string, euid int, env []string) map[string]Result {
		dir := t.TempDir()
		st := "NoNewPrivs:\t1\nSeccomp:\t2\n"
		for _, k := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
			st += k + ":\t" + caps + "\n"
		}
		os.WriteFile(filepath.Join(dir, "status"), []byte(st), 0o600)
		os.WriteFile(filepath.Join(dir, "mountinfo"), []byte("1 0 0:1 / / "+mountOpts+" - overlay o rw\n"), 0o600)
		s := System{Proc: dir, Euid: euid, Environ: env, Sockets: []string{filepath.Join(dir, "docker.sock")}}
		m := map[string]Result{}
		for _, r := range append(append(checkProcess(p, s), checkFilesystem(p, s)...), checkEnv(p, s)) {
			m[r.Rule] = r
		}
		return m
	}
	for rule, r := range run("0000000000000400", "ro,relatime", 1000, []string{"PATH=/bin"}) {
		if r.Status != Pass {
			t.Errorf("good: %s = %s %s", rule, r.Status, r.Detail)
		}
	}
	bad := run("0000000000200400", "rw", 0, []string{"GITHUB_TOKEN=hunter2"})
	for _, rule := range []string{"process.root", "process.capabilities", "filesystem.root_readonly", "env.forbid"} {
		if bad[rule].Status != Fail {
			t.Errorf("bad: %s = %s", rule, bad[rule].Status)
		}
		if strings.Contains(bad[rule].Detail, "hunter2") {
			t.Errorf("%s prints a secret value", rule)
		}
	}
}

func TestExitCode(t *testing.T) {
	for _, tc := range []struct {
		in   []Status
		want int
	}{{[]Status{Pass, NotChecked}, 0}, {[]Status{Unknown, Fail}, 1}, {[]Status{Pass, Unknown}, 2}, {[]Status{NotChecked}, 2}} {
		var rs []Result
		for _, s := range tc.in {
			rs = append(rs, Result{Status: s})
		}
		if got := ExitCode(rs); got != tc.want {
			t.Errorf("%v: %d, want %d", tc.in, got, tc.want)
		}
	}
}
