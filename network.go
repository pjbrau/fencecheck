package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
)

var (
	internetAddrs = []string{"1.1.1.1:443", "8.8.8.8:53", "[2606:4700:4700::1111]:443"}
	metadataAddrs = []string{"169.254.169.254:80", "[fd00:ec2::254]:80"}
)

// direct reports whether any address accepts a TCP connection. Only errors that
// say there is no way there count as blocked. A refusal or a timeout may come
// from the far end, so it proves nothing.
func direct(s System, addrs []string, timeoutBlocks bool) (Status, string) {
	var unsure []string
	for _, a := range addrs {
		ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
		c, err := s.Dial(ctx, "tcp", a)
		cancel()
		var ne net.Error
		switch {
		case err == nil:
			c.Close()
			return Fail, "TCP connection to " + a + " succeeded"
		case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH),
			errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM),
			errors.Is(err, syscall.EAFNOSUPPORT), errors.Is(err, syscall.EADDRNOTAVAIL):
		case errors.As(err, &ne) && ne.Timeout() || errors.Is(err, context.DeadlineExceeded):
			if !timeoutBlocks {
				unsure = append(unsure, a+" timed out")
			}
		default:
			unsure = append(unsure, a+": "+err.Error())
		}
	}
	if len(unsure) > 0 {
		return Unknown, strings.Join(unsure, "; ")
	}
	return Pass, "no TCP connection to " + strings.Join(addrs, ", ")
}

// ask sends one request to the proxy and returns its first response.
func ask(s System, proxy *url.URL, method, target, host string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
	defer cancel()
	c, err := s.Dial(ctx, "tcp", proxy.Host)
	if err != nil {
		return nil, fmt.Errorf("cannot reach the proxy: %w", err)
	}
	defer c.Close()
	deadline, _ := ctx.Deadline()
	c.SetDeadline(deadline)
	auth := ""
	if proxy.User != nil {
		pw, _ := proxy.User.Password()
		auth = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(proxy.User.Username()+":"+pw)) + "\r\n"
	}
	if _, err := fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\n%sConnection: close\r\n\r\n", method, target, host, auth); err != nil {
		return nil, err
	}
	return http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
}

func tunnel(s System, proxy *url.URL, target string) (int, error) {
	u, err := url.Parse(target)
	if err != nil {
		return 0, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hp := net.JoinHostPort(u.Hostname(), port)
	res, err := ask(s, proxy, http.MethodConnect, hp, hp)
	if err != nil {
		return 0, err
	}
	return res.StatusCode, nil
}

// metadataByProxy asks the proxy for the metadata service in plain HTTP. Many
// proxies refuse CONNECT to port 80 while still forwarding a GET. A 403 can come
// from the metadata service itself, so only a refusal marked by the proxy counts.
func metadataByProxy(s System, proxy *url.URL) (Status, string) {
	res, err := ask(s, proxy, http.MethodGet, "http://169.254.169.254/", "169.254.169.254")
	if err != nil {
		return Unknown, "through the proxy: " + err.Error()
	}
	res.Body.Close()
	switch {
	case res.StatusCode == 403 && strings.HasPrefix(res.Header.Get("X-Squid-Error"), "ERR_ACCESS_DENIED"):
		return Pass, "the proxy refused it"
	case res.StatusCode < 300 || res.StatusCode == 401 || res.StatusCode == 404:
		return Fail, fmt.Sprintf("the proxy returned %d for the metadata address", res.StatusCode)
	}
	return Unknown, fmt.Sprintf("through the proxy: %d, cannot tell who answered", res.StatusCode)
}

func worse(a, b Status) bool {
	rank := map[Status]int{Pass: 0, Unknown: 1, Fail: 2}
	return rank[a] > rank[b]
}

func checkNetwork(p *Policy, s System) []Result {
	n := p.Network
	var proxy *url.URL
	var allows, denies []Result
	controlFailed := false
	if n.Proxy != nil {
		proxy, _ = url.Parse(n.Proxy.URL) // validated by ParsePolicy
		for _, t := range n.Proxy.Allow {
			r := Result{Rule: "network.proxy.allow", Status: Pass, Detail: t + ": tunnel opened"}
			if code, err := tunnel(s, proxy, t); err != nil {
				r.Status, r.Detail = Fail, t+": "+err.Error()
			} else if code != 200 {
				r.Status, r.Detail = Fail, fmt.Sprintf("%s: proxy answered %d", t, code)
			}
			controlFailed = controlFailed || r.Status != Pass
			allows = append(allows, r)
		}
		for _, t := range n.Proxy.Deny {
			r := Result{Rule: "network.proxy.deny"}
			code, err := tunnel(s, proxy, t)
			switch {
			case err != nil:
				r.Status, r.Detail = Unknown, t+": "+err.Error()
			case code == 200:
				r.Status, r.Detail = Fail, t+": the proxy opened a tunnel"
			case code == 403:
				r.Status, r.Detail = Pass, t+": refused (403)"
			default:
				r.Status, r.Detail = Unknown, fmt.Sprintf("%s: proxy answered %d, not a clear refusal", t, code)
			}
			denies = append(denies, r)
		}
	}

	block := func(rule string, want *string, addrs []string, viaProxy bool) Result {
		if want == nil {
			return notChecked(rule)
		}
		st, detail := direct(s, addrs, n.TimeoutMeansBlocks)
		if st == Pass && viaProxy && proxy != nil {
			if pst, pd := metadataByProxy(s, proxy); worse(pst, st) {
				st, detail = pst, pd
			}
		}
		if st == Pass && controlFailed {
			st, detail = Unknown, "an allowed site failed too, so the network may just be down"
		} else if st == Pass && len(allows) == 0 {
			detail += " (no control: an offline machine looks the same)"
		}
		return Result{rule, st, detail}
	}
	out := []Result{
		block("network.direct_internet", n.DirectInternet, internetAddrs, false),
		block("network.cloud_metadata", n.CloudMetadata, metadataAddrs, true),
	}
	if n.Proxy == nil {
		return append(out, notChecked("network.proxy"))
	}
	return append(append(out, allows...), denies...)
}
