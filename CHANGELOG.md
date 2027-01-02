# Changelog

## Unreleased

- Accept `unix+socks5://[user:pass@]/path` to reach a SOCKS5 proxy over a Unix
  socket. Generic UDP and warm sessions are refused in that mode.
- Add `--tor-dns`, which answers UDP/53 with Tor's SOCKS5 `RESOLVE` and
  `RESOLVE_PTR` commands.

## 0.5.1

- Support static `x86_64-unknown-linux-musl` builds by using target-specific
  seccomp `ioctl` request typing and avoiding deprecated `libc` time aliases
  in `SO_RCVTIMEO` setup.
- Add `x86_64-unknown-linux-musl` Clippy, test, release build, and static
  linkage verification to CI, and publish static `x86_64-linux-musl` release
  archives alongside `x86_64-linux-gnu`.
- Restructure `README.md` with a runnable quick start and extract detailed
  socket semantics, resource limits, and metrics reference into
  `docs/COMPATIBILITY.md`; clarify DNS-over-TCP routing precedence and relayed
  UDP epoll behavior.
- Remove the redundant `package.homepage` field from `Cargo.toml`.

## 0.5.0

- Require Rust 1.95 or newer for building from source; the Linux x86_64,
  kernel 6.9 baseline is unchanged.
- Decouple direct, SOCKS5, and DNS sends from response waits. Silent peers no
  longer throttle subsequent datagrams; delayed, reordered, and multiple
  responses are received independently. DNS-over-TCP pipelines queries and
  retains partial frames across readiness events.
- Isolate backpressure with separate bounded direct, SOCKS5, and DNS queues
  per relay. Initial proxy setup remains blocking; successful sends acknowledge
  queue admission rather than delivery.
- Reclaim relay workers when their last owner disappears and wake established
  I/O immediately on shutdown, without waiting for a response timeout.
- Virtualize the first lazy/DNS `sendmmsg(2)` batch, including mixed routing
  and partial completion. Clamp batch lengths to Linux's `UIO_MAXIOV` and keep
  kernel descriptor validation for empty send batches.
- Preserve aliases created after lazy replacement and report logical Internet
  socket identity for lazy and DNS relays as well as stable relays.
- Reserve stable UDP bind and automatic ports before reporting success;
  reject bind-after-send/connect. Disconnect releases unlocked ports before
  returning, even during proxy setup, while retaining explicitly bound IPs.
- Preserve the original UDP transport family across direct destination changes,
  including IPv4/IPv6 switching on dual-stack sockets.
- Reject oversized UDP sends with `EMSGSIZE`, including conservative SOCKS5
  payload ceilings of 65497 bytes for IPv4 and 65485 for IPv6 destinations;
  direct and DNS routes retain their native family limits.
- Preserve local send/setup error codes and report exhausted relay capacity
  as `ENOBUFS`. Clear control-data lengths on emulated receives.
- Count asynchronous UDP forwarding failures in the `udp_dropped_jobs` run
  summary without requiring debug logs, including DNS stream-capacity drops.
- Wait for target termination through a pidfd instead of polling every 10 ms,
  and split the supervisor into focused modules.
- Sweep closed stable UDP relays on a dedicated low-priority thread instead of
  the blocking-receive reactor, so the host-wide `/proc/net/unix` read no
  longer delays ready receives or armed `SO_RCVTIMEO`/`recvmmsg` deadlines.
  Sweeps that reclaim nothing back off from one second to at most 30.
- Select the UDP socket identity model with `--udp-socket-mode=lazy|stable` or
  the `udp_socket_mode` configuration key, and reject `stable` without
  `--enable-udp` at startup. `SUP_UDP_SOCKET_MODE` remains a deprecated,
  lowest-precedence alias for one release and now prints a notice.

## 0.4.0

- Add an opt-in stable UDP socket mode (`SUP_UDP_SOCKET_MODE=stable` with
  `--enable-udp`) that injects the relay endpoint at `socket(2)` time, so the
  open file description survives `dup(2)`, `fork(2)`, and close races. The
  default lazy first-send replacement path is unchanged.
- Key stable relay state by `SO_COOKIE` and reclaim idle relays through a
  low-frequency sweep that confirms the target socket is gone; capacity-bound
  admission sweeps and retries instead of failing early.
- Virtualize `bind(2)`, `getsockname(2)`, `getpeername(2)`, and the
  `SOL_SOCKET` identity options for stable UDP sockets, preserving Linux
  destination and bind family rules, `AF_UNSPEC` connect and name handling,
  invalid port errors, and short or negative `getsockopt(2)` lengths.
- Model Linux default dual-stack behavior for stable IPv6 UDP sockets and
  report logical addresses in the socket's own family, so dual-stack peers and
  response sources appear as v4-mapped addresses.
- Rewrite `sendmmsg(2)` destinations and serve `recvmmsg(2)` through the
  receive supervisor, preserving per-entry length, flags, source, `MSG_PEEK`,
  `MSG_TRUNC`, `MSG_WAITFORONE`, partial completion, and remaining-timeout
  writeback.
- Preserve numeric UDP response sources from the SOCKS5 UDP response header or
  the direct worker's kernel peer for `recvfrom(2)`, `recvmsg(2)`, and each
  `recvmmsg(2)` entry.
- Honor `SO_RCVTIMEO` for blocking relayed receives, including per-entry
  re-arming across `recvmmsg(2)` batches and transfer of a pre-existing timeout
  across lazy replacement.
- Keep UDP-Lite sockets in the kernel instead of emulating their sends and
  connects.
- Match Linux validation for UDP destination name lengths, zero-length names,
  and oversized receive iovec segments.

## 0.3.0

- Require Linux 6.9 or newer so notification threads always support reliable
  descriptor inspection through thread-scoped pidfds.
- Apply one absolute timeout across proxy resolution, connection attempts, and
  handshakes.
- Route IPv4-mapped IPv6 destinations through both IPv6 and IPv4 policy rules.
- Decode and validate percent-encoded SOCKS5 credentials during startup.
- Bound UDP relay workers, queues, and payload memory.
- Cache thread-scoped pidfds to avoid repeated descriptor-inspection setup.

## 0.2.0

- Reject invalid and unsupported configuration combinations at startup.
- Serialize UDP relay injection with trapped descriptor replacement.
- Keep proxy handshake timeouts out of target TCP connections.
- Terminate the target when seccomp notification handling fails fatally.
- Keep the notification listener alive for adopted target descendants.
- Bound UDP job queues while preserving blocking receive behavior.
- Complete ready UDP receives in parallel without letting quiet sockets occupy
  notification workers.
- Clarify that generic UDP and complete Linux socket semantics remain
  experimental.

## 0.1.0

- Initial release of `yatht`.
- Transparent TCP `connect(2)` redirection through SOCKS5 or HTTP CONNECT.
- Optional UDP/53 DNS-over-TCP redirection.
- Optional generic UDP redirection through SOCKS5 UDP ASSOCIATE.
- CIDR-based direct/proxy routing controls.
