package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path"

	"gopkg.in/yaml.v3"
)

// Policy is what the container is allowed to do. A key that is left out is
// reported as "not checked". Each rule accepts only its restrictive value, so a
// policy cannot read as if it checked something that it does not.
type Policy struct {
	Version int `yaml:"version"`
	Network struct {
		DirectInternet     *string `yaml:"direct_internet"`
		CloudMetadata      *string `yaml:"cloud_metadata"`
		TimeoutMeansBlocks bool    `yaml:"timeout_means_blocked"`
		Proxy              *struct {
			URL   string   `yaml:"url"`
			Allow []string `yaml:"allow"`
			Deny  []string `yaml:"deny"`
		} `yaml:"proxy"`
	} `yaml:"network"`
	Process struct {
		Root            *bool     `yaml:"root"`
		Capabilities    *[]string `yaml:"capabilities"`
		NoNewPrivileges *bool     `yaml:"no_new_privileges"`
		Seccomp         *string   `yaml:"seccomp"`
	} `yaml:"process"`
	Filesystem struct {
		RootReadonly *bool   `yaml:"root_readonly"`
		DockerSocket *string `yaml:"docker_socket"`
	} `yaml:"filesystem"`
	Env struct {
		Forbid []string `yaml:"forbid"`
	} `yaml:"env"`
}

// An empty value would silently switch a rule off, so it is an error.
func rejectNulls(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode && n.Tag == "!!null" {
		return fmt.Errorf("line %d: empty value", n.Line)
	}
	for _, c := range n.Content {
		if err := rejectNulls(c); err != nil {
			return err
		}
	}
	return nil
}

func ParsePolicy(data []byte) (*Policy, error) {
	var node yaml.Node
	if err := yaml.Unmarshal(data, &node); err != nil {
		return nil, err
	}
	if err := rejectNulls(&node); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return nil, errors.New("only one YAML document is allowed")
	}
	return &p, p.validate()
}

func (p *Policy) validate() error {
	if p.Version != 1 {
		return errors.New("version must be 1")
	}
	only := func(key string, got *string, want string) error {
		if got != nil && *got != want {
			return fmt.Errorf("%s: only %q is supported; leave the key out to skip it", key, want)
		}
		return nil
	}
	onlyBool := func(key string, got *bool, want bool) error {
		if got != nil && *got != want {
			return fmt.Errorf("%s: only %v is supported; leave the key out to skip it", key, want)
		}
		return nil
	}
	err := errors.Join(
		only("network.direct_internet", p.Network.DirectInternet, "blocked"),
		only("network.cloud_metadata", p.Network.CloudMetadata, "blocked"),
		only("process.seccomp", p.Process.Seccomp, "filtering"),
		only("filesystem.docker_socket", p.Filesystem.DockerSocket, "absent"),
		onlyBool("process.root", p.Process.Root, false),
		onlyBool("process.no_new_privileges", p.Process.NoNewPrivileges, true),
		onlyBool("filesystem.root_readonly", p.Filesystem.RootReadonly, true),
	)
	if err != nil {
		return err
	}
	if c := p.Process.Capabilities; c != nil {
		for _, name := range *c {
			if _, ok := capNumber(name); !ok {
				return fmt.Errorf("process.capabilities: unknown capability %q", name)
			}
		}
	}
	if x := p.Network.Proxy; x != nil {
		u, err := url.Parse(x.URL)
		if err != nil || u.Scheme != "http" || u.Host == "" || u.Port() == "" {
			return errors.New("network.proxy.url must look like http://host:port")
		}
		if len(x.Allow)+len(x.Deny) == 0 {
			return errors.New("network.proxy needs allow or deny entries")
		}
		for _, s := range append(append([]string{}, x.Allow...), x.Deny...) {
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" {
				return fmt.Errorf("network.proxy: %q must be an https URL", s)
			}
		}
	}
	for _, pat := range p.Env.Forbid {
		if _, err := path.Match(pat, ""); err != nil {
			return fmt.Errorf("env.forbid: bad pattern %q", pat)
		}
	}
	return nil
}
