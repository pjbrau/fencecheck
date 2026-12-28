# fencecheck

Say what a container is allowed to do. Run one binary inside it. It fails if the container can do more.

A container started with default settings plus one token, from the demo in this repository's CI
(long lines shortened):

```
FAIL        network.direct_internet      "TCP connection to 1.1.1.1:443 succeeded"
FAIL        network.cloud_metadata       "TCP connection to 169.254.169.254:80 succeeded"
FAIL        process.root                 "running as user 0"
FAIL        process.capabilities         "also held: CHOWN, DAC_OVERRIDE, FOWNER, ..."
FAIL        process.no_new_privileges    "NoNewPrivs is 0, want 1"
PASS        process.seccomp
FAIL        filesystem.root_readonly     "/ is writable"
PASS        filesystem.docker_socket     "no socket at the usual paths or in the mount list"
FAIL        env.forbid                   "present: GITHUB_TOKEN"
```

## Use

    CGO_ENABLED=0 go build .
    docker run --rm -v "$PWD/fencecheck:/fencecheck:ro" -v "$PWD/example.yaml:/policy.yaml:ro" \
      --entrypoint /fencecheck YOUR_IMAGE -policy /policy.yaml

Start the container with the same options you use in production. `demo/run.sh` shows a good one and a bad one.

Exit code: `0` pass, `1` something failed, `2` something could not be determined, `3` usage or policy error.

## Rules
Write only the restrictive value shown in [example.yaml](example.yaml). Leave a key out to skip it;
it is then reported as `NOT CHECKED`. Unknown keys and empty values are errors.

| Rule | What is tested |
|---|---|
| `direct_internet` | TCP to 1.1.1.1:443, 8.8.8.8:53 and one IPv6 address |
| `cloud_metadata` | TCP to the metadata addresses and, if a proxy is listed, a GET through it |
| `proxy.allow` / `deny` | an HTTPS tunnel opens / is refused with 403 |
| `root`, `capabilities`, `no_new_privileges`, `seccomp` | the user id and `/proc/self/status` |
| `root_readonly` | the mount options of `/` |
| `docker_socket` | the usual paths and the mount list |
| `env.forbid` | variable names matching a pattern; values are never printed |

A timeout is `UNKNOWN` unless you set `network.timeout_means_blocked: true`. If an `allow` entry
fails, blocked results become `UNKNOWN`, because the network may just be down.

## Design
The aim is to never report a pass that was not observed.

- **A timeout is not a block.** It may only be a slow network.
- **Blocked is not the same as offline.** The allowed sites act as a control.
- **Skipped rules are listed**, so a short policy cannot look like a full one.
- **Typos are errors**, so a rule cannot be skipped silently.

It does not try escape exploits, check for kernel CVEs, read Kubernetes manifests or fix what it finds.

## Limits
It tests the listed rules from inside, at one moment. **Passing does not prove a container is secure.**

- No UDP or DNS leak tests, and only the addresses above are probed.
- Without an `allow` entry, an offline machine looks like a well isolated one.
- A metadata refusal through the proxy is only recognised from Squid; other proxies give `UNKNOWN`.
- Other writable mounts, sockets at unusual paths and remote Docker daemons are not checked.
- Not tested under gVisor or other sandboxed runtimes, where the process and mount rules may read differently.
- Linux only.

Apache-2.0.
