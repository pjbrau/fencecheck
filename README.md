# fencecheck

Say what a container is allowed to do. Run one binary inside it. It fails if the container can do more.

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

## Limits
It tests the listed rules from inside, at one moment. **Passing does not prove a container is secure.**

- No UDP or DNS leak tests, and only the addresses above are probed.
- Without an `allow` entry, an offline machine looks like a well isolated one.
- A metadata refusal through the proxy is only recognised from Squid; other proxies give `UNKNOWN`.
- Other writable mounts, sockets at unusual paths and remote Docker daemons are not checked.
- Not tested under gVisor or other sandboxed runtimes, where the process and mount rules may read differently.
- Linux only.

Apache-2.0.
