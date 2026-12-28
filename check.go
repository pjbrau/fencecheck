package main

import (
	"context"
	"net"
	"os"
	"time"
)

type Status string

const (
	Pass       Status = "PASS"
	Fail       Status = "FAIL"
	Unknown    Status = "UNKNOWN"
	NotChecked Status = "NOT CHECKED"
)

type Result struct {
	Rule   string `json:"rule"`
	Status Status `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// System is everything the checks read, so that tests can replace it.
type System struct {
	Dial    func(ctx context.Context, network, addr string) (net.Conn, error)
	Proc    string // normally /proc/self
	Sockets []string
	Euid    int
	Environ []string
	Timeout time.Duration
}

func realSystem(timeout time.Duration) System {
	d := &net.Dialer{}
	return System{Dial: d.DialContext, Proc: "/proc/self",
		Sockets: []string{"/var/run/docker.sock", "/run/docker.sock"},
		Euid:    os.Geteuid(), Environ: os.Environ(), Timeout: timeout}
}

func Run(p *Policy, s System) []Result {
	return append(append(append(checkNetwork(p, s), checkProcess(p, s)...), checkFilesystem(p, s)...), checkEnv(p, s))
}

// ExitCode: 1 if anything failed, else 2 if anything is unknown or nothing was
// checked, else 0.
func ExitCode(rs []Result) int {
	code, passed := 0, false
	for _, r := range rs {
		switch r.Status {
		case Fail:
			return 1
		case Unknown:
			code = 2
		case Pass:
			passed = true
		}
	}
	if code == 0 && !passed {
		return 2
	}
	return code
}

func notChecked(rule string) Result { return Result{Rule: rule, Status: NotChecked} }
