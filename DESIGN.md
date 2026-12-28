# fencecheck (working name)

Say what a container is allowed to do. Run one binary inside it. It fails if the container can do more.

## Example policy
```yaml
version: 1
network:
  direct_internet: blocked
  cloud_metadata: blocked
  proxy:
    url: http://egress-proxy:3128
    allow: [https://api.github.com]   # must work
    deny:  [https://example.com]      # must be refused
process:
  root: false
  capabilities: []                    # the most it may hold
  no_new_privileges: true
  seccomp: filtering
filesystem:
  root_readonly: true
  docker_socket: absent
env:
  forbid: ["*_TOKEN", "*_KEY", "*_SECRET"]   # names only; values are never read or printed
```

## Output
```
PASS     network.direct_internet   connect 1.1.1.1:443: network unreachable
FAIL     network.proxy.deny        https://example.com answered 200
UNKNOWN  network.cloud_metadata    timed out: cannot tell "blocked" from "slow"
```
Exit code: 0 all pass, 1 any fail, 2 any unknown and no fail.

## Decisions to make
1. **Is a timeout a pass?** Proposed: no, UNKNOWN. A firewall that drops packets then needs
   `timeout_means_blocked: true`, so the choice is visible in the policy.
2. **How to know "blocked" is not just "offline"?** Proposed: the proxy `allow` entries act as the
   control. If they fail too, every network block is UNKNOWN.
3. **Policy keys left out:** proposed to be reported as "not checked", never as passed.
4. **Unknown keys in the policy:** proposed to be an error, so a typo cannot silently skip a rule.
5. **Language:** Go, standard library plus one YAML parser.

## Not in the first version
Escape exploits, kernel CVE checks, Kubernetes manifests, fixing what it finds.

## Limits, for the README
It tests the listed rules from inside, at one moment. Passing does not prove a container is secure.

## First version
Policy loader, the checks above, text and JSON output, a CI example, and a demo with one good and
one badly configured container. Linux only. Licence: Apache-2.0.
