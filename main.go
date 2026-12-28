// Command fencecheck tests, from inside a container, that it can do no more than
// a policy says.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"
)

func report(w io.Writer, rs []Result, asJSON bool) error {
	if asJSON {
		e := json.NewEncoder(w)
		e.SetIndent("", "  ")
		return e.Encode(rs)
	}
	for _, r := range rs {
		detail := ""
		if r.Detail != "" { // quoted, so that nothing in it can forge a report line
			detail = " " + strconv.Quote(r.Detail)
		}
		if _, err := fmt.Fprintf(w, "%-11s %-28s%s\n", r.Status, r.Rule, detail); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	policy := flag.String("policy", "fencecheck.yaml", "policy file")
	asJSON := flag.Bool("json", false, "print JSON")
	timeout := flag.Duration("timeout", 5*time.Second, "limit for each network probe")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: fencecheck [-policy file] [-json] [-timeout 5s]\nexit: 0 pass, 1 fail, 2 unknown, 3 usage or policy error")
		flag.PrintDefaults()
	}
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError)
	die := func(err error) {
		fmt.Fprintln(os.Stderr, "fencecheck:", err)
		os.Exit(3)
	}
	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		os.Exit(3)
	}
	if flag.NArg() > 0 || *timeout <= 0 {
		die(fmt.Errorf("unexpected argument or bad timeout"))
	}
	data, err := os.ReadFile(*policy)
	if err != nil {
		die(err)
	}
	p, err := ParsePolicy(data)
	if err != nil {
		die(err)
	}
	rs := Run(p, realSystem(*timeout))
	if err := report(os.Stdout, rs, *asJSON); err != nil {
		die(err)
	}
	os.Exit(ExitCode(rs))
}
