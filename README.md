# socket-tarpit

[![CI](https://github.com/kmasinde/socket-tarpit/actions/workflows/ci.yml/badge.svg)](https://github.com/kmasinde/socket-tarpit/actions/workflows/ci.yml)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

A live **socket-takeover tarpit**. It repurposes the zero-downtime deployment
primitive — passing a live socket between processes with `SCM_RIGHTS` — as a
defensive deception: a flagged connection is diverted, **mid-session and
without the client noticing**, onto a decoy that holds it in a tarpit.

This is the reference implementation from the thesis *"Socket Takeover Tarpit:
Repurposing Zero-Downtime Deployment Primitives for Attacker Deception."* It is
a research proof of concept, not a hardened product (see **Limitations**).

## Why

Against an attacker already inside a live connection, the usual responses force
a trade-off: **blocking** stops the attack but tears the connection down and
reveals the defence, while **rate-limiting** stays quiet but keeps leaking real
data. The tarpit handoff is the only response that stops the leak, stays
invisible, and detains the attacker at once.

## Install

```bash
pip install socket-tarpit          # from a wheel/PyPI
pip install .                      # from a source checkout
```

Requires **Python 3.9+** (for `socket.send_fds` / `recv_fds`) on **Linux**
(descriptor passing over Unix domain sockets is POSIX; `SCM_RIGHTS` works
between processes on the same host only).

## Command line

Run the decoy first, then the server in tarpit mode:

```bash
socket-tarpit-decoy                          # terminal 1
socket-tarpit-server --mode tarpit           # terminal 2
```

Other mitigation modes for comparison:

```bash
socket-tarpit-server --mode none
socket-tarpit-server --mode block
socket-tarpit-server --mode rate_limit
```

Options: `--host`, `--port` (default 9000), `--detector {rate,multi}`,
`--control <path>`, `--interval` (decoy trickle seconds).

## Protecting a real backend (gateway)

The deployment form is a gateway that sits in front of an **unmodified** backend
(any TCP service — an HTTP API, a database proxy, …). It proxies legitimate
traffic through to the backend and diverts abusive clients, mid-session, into the
tarpit. The backend needs no changes.

```bash
socket-tarpit-decoy                                        # terminal 1
socket-tarpit-gateway --listen 0.0.0.0:8080 --backend 127.0.0.1:9100   # terminal 2
```

```
client ──▶ [ gateway :8080 ] ──▶ [ your backend :9100 ]      (good traffic)
                  │
                  └── SCM_RIGHTS handoff ──▶ [ decoy / tarpit ]   (abusive traffic)
```

A legitimate client is served by the backend as usual; a client that turns
abusive has that one socket handed to the decoy and is held in the tarpit, while
the backend never sees it again.

## Library

```python
from socket_tarpit import TarpitServer, Decoy, MultiSignalDetector

# In the decoy process:
Decoy().run()

# In the service process:
TarpitServer(port=9000, detector_factory=MultiSignalDetector, mode="tarpit").serve_forever()
```

The pieces are independent and reusable:

```python
from socket_tarpit import send_connection, tarpit, RateDetector

send_connection(conn, "203.0.113.7:51514")   # hand a live socket to the decoy
```

A detector just needs `observe(timestamp, payload) -> bool` and `score() -> float`,
so you can plug in your own.

## How the handoff works

A TCP connection lives in the **kernel**; a process only holds a *file
descriptor* to it. `send_connection` passes that descriptor to the decoy over a
Unix domain socket as `SCM_RIGHTS` ancillary data; the kernel duplicates the
same socket object into the decoy, and the server then closes its own copy,
leaving the decoy the sole owner. The kernel socket is never closed or
recreated, so the client sees no reset and no re-handshake.

## Limitations (research proof of concept)

- **Same host only** — `SCM_RIGHTS` cannot cross machines. Cross-host migration
  would need TCP connection repair or an eBPF scheme.
- **Unencrypted traffic** — a TLS-terminated connection's session keys live in
  the server process, so the raw socket alone is not enough for the decoy.
- **One thread per captured connection** — fine for a demonstration; a
  deployable decoy would use async I/O and bound the tarpit duration.

## Publishing (maintainers)

Releases are published to PyPI automatically when a version tag is pushed, via
`.github/workflows/release.yml` using PyPI **trusted publishing** (no tokens
stored). One-time setup:

1. On **pypi.org**, go to *Your projects → Publishing → Add a pending publisher*
   and register: PyPI project name `socket-tarpit`, owner `kmasinde`,
   repository `socket-tarpit`, workflow `release.yml`, environment `pypi`.
2. In the GitHub repo, create an **Environment** named `pypi`
   (Settings → Environments).

Then cut a release:

```bash
# bump the version in pyproject.toml first, e.g. 0.1.0 -> 0.1.1
git tag v0.1.0
git push origin v0.1.0
```

The workflow builds the wheel + sdist and publishes them. After that,
`pip install socket-tarpit` works from any machine.

## License

MIT
