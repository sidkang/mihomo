# Mihomo Infra Fork (`README_INFRA.md`)

Custom infrastructure fork of `metacubex/mihomo` (base tag **`v1.19.33`**). All fork-specific logic lives under [`internal/infra/`](internal/infra/) with minimal hooks into upstream packages so upstream rebases stay low-conflict.

## Remotes & `jj` Upgrade Workflow

This repository uses `jj` colocated with Git:

- `upstream`: `https://github.com/MetaCubeX/mihomo.git`
- `origin`: `https://github.com/sidkang/mihomo.git`

To rebase onto a newer upstream release tag (for example `v1.19.34`):

```sh
jj git fetch --remote upstream
jj rebase -b main -d v1.19.34
```

Verify after rebasing:

```sh
go test -race ./internal/infra/... ./adapter/outboundgroup/... ./hub/route/... ./constant/... ./listener/tunnel/... ./transport/socks4/... ./transport/socks5/... ./listener/socks/... ./listener/http/... ./listener/mixed/...
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags with_gvisor .
```

## CI, Container Images, and Static Release Binaries

- **Dockerfile**: Multi-stage source build (`golang:1.24-alpine` builder -> `alpine:3.22` runtime with zero `RUN` instructions in the target stage so cross-platform `linux/amd64,linux/arm64` builds run without QEMU/binfmt). Cross-compiles with `GOAMD64=v1` on `amd64`, `-tags with_gvisor -trimpath`, copies `ca-certificates.crt` and `/usr/share/zoneinfo` from the builder, and pre-seeds `geoip.metadb`, `geosite.dat`, and `geoip.dat` in `/root/.config/mihomo/`.
- **GitHub Actions ([`.github/workflows/build.yml`](.github/workflows/build.yml))**: Runs `test` (`go test -race` across fork packages), native per-architecture image builds (`ubuntu-24.04` for `linux/amd64` and `ubuntu-24.04-arm` for `linux/arm64`) pushed by digest to `ghcr.io/sidkang/mihomo`, and a `merge` job that creates the multi-arch OCI manifest index under concurrency group `mihomo-${{ github.ref }}` (`cancel-in-progress: false`):
  - Branch pushes (`main`): pushes multi-arch `ghcr.io/sidkang/mihomo:<yy>w<ww>` and `:latest`.
  - Tag pushes (`refs/tags/v*`) or `workflow_dispatch` with `release_tag`: pushes `ghcr.io/sidkang/mihomo:<tag>` and `:latest`.
  - Tag pushes (`refs/tags/v*`): extracts `/mihomo` from the pushed per-arch images, compresses `mihomo-linux-amd64.gz` (`GOAMD64=v1`) and `mihomo-linux-arm64.gz`, generates `SHA256SUMS`, and uploads them to the GitHub Release using `GITHUB_TOKEN`.

---

## 1. Dynamic `weighted` Load-Balance

Implemented in [`internal/infra/weighted.go`](internal/infra/weighted.go).

### YAML Configuration

```yaml
proxy-groups:
  - name: egress-pool
    type: load-balance
    strategy: weighted
    # Defaults empty-fallback to REJECT; DIRECT and COMPATIBLE are rejected so
    # all-zero weights always fail closed.
    # Optional initial integer weights: each weight in [0, 1_000_000], sum <= 1_000_000_000.
    # (If omitted, all members default to 1; when non-empty, unlisted members default to 0.)
    weights:
      node-a: 70
      node-b: 30
    proxies:
      - node-a
      - node-b
```

- **Fail-closed fallback**: `strategy: weighted` defaults `empty-fallback` to `REJECT` and rejects `DIRECT` or `COMPATIBLE` fallbacks. When all effective weights are `0`, `PickWeightedIndex` returns `-1` and traffic routes to `empty-fallback` rather than leaking onto unapproved nodes.
- **Weight bounds**: Individual weights must satisfy `0 <= weight <= 1,000,000`, and the total sum across a group must not exceed `1,000,000,000`.
- **Selection & hot reload**: Selection prefers alive members (`AliveForTestUrl`) with weight `> 0`; if none are alive, it falls back to any member with weight `> 0` before `empty-fallback`. `hash-key` is rejected on `strategy: weighted`. Weight updates swap an atomic snapshot (`atomic.Pointer`) so active connections are never interrupted.

### REST API (`PUT /proxies/{name}/weights`)

Exposed on the external controller HTTP and Unix socket API:

```sh
curl -fsS --unix-socket /run/mihomo-control/mihomo.sock \
  -X PUT \
  -H 'Content-Type: application/json' \
  -d '{"weights":{"node-a":80,"node-b":20}}' \
  http://localhost/proxies/egress-pool/weights
```

- Returns `204 No Content` on success (`400 Bad Request` on missing `weights`, non-`weighted` group, negative/over-limit weight, sum `> 1,000,000,000`, or unknown member proxy name).
- `GET /proxies/{name}` also includes `"strategy": "weighted"` and `"weights": { ... }` in the group JSON.

---

## 2. Listener Security: `proxy-protocol`, Audit Logs, and Cooldown

Implemented in [`internal/infra/audit.go`](internal/infra/audit.go).

### Listener YAML Options

```yaml
listeners:
  - name: socks-public
    type: socks
    listen: 0.0.0.0
    port: 1080
    proxy-protocol: true
    # CIDRs allowed to send PROXY protocol v1/v2 headers (defaults to loopback + private ranges).
    # Untrusted peers are rejected; trusted peers MUST send a valid PROXY header.
    proxy-protocol-trusted:
      - 127.0.0.0/8
      - 172.16.0.0/12
    auth-ban-failures: 5       # 0 disables in-memory Accept() cooldown
    auth-ban-window: 60        # Failure counting window in seconds (default 60)
    auth-ban-duration: 900     # Ban duration in seconds (default 900)
```

- **Trusted PROXY protocol (`proxy-protocol-trusted`)**: When `proxy-protocol: true` is enabled, only peers matching `proxy-protocol-trusted` (defaulting to loopback + private ranges) may connect and MUST send a valid PROXY protocol v1/v2 header within the read timeout; untrusted peers are rejected immediately so external clients cannot spoof `src=<ip>`.
- **Exempt networks (`IsExemptAddr`)**: Invalid, loopback, private (RFC1918 / ULA), link-local unicast/multicast, and CGNAT (`100.64.0.0/10`) addresses are never banned by the in-memory `CooldownGuard`.
- **Bounded memory**: `CooldownGuard` caps tracked IPs at `4096`; the audit log rate-limiter caps tracked `(kind, listener, ip)` keys at `4096`.
- **Log safety & rate-limiting**: Secrets, passwords, tokens, and traffic destinations are never logged. `listener`, `proto`, and `reason` tokens are sanitized to `[A-Za-z0-9_.-]` (max 64 bytes). Emission is capped at `5` lines per `(kind, listener, ip)` per `10s` window; suppressed count is appended as `suppressed=<N>` on the next emitted line.

### Exact Audit Log Formats

Emitted via `log.Warnln` (loopback sources are omitted):

```text
[AUTH-FAIL] listener=<name> proto=<proto> src=<ip> reason=<reason>
[AUTH-FAIL] listener=<name> proto=<proto> src=<ip> reason=<reason> suppressed=<n>
[FALLBACK] listener=<name> proto=<proto> src=<ip>
[FALLBACK] listener=<name> proto=<proto> src=<ip> suppressed=<n>
```

### `fail2ban` Configuration (Split Jails)

Keep `[AUTH-FAIL]` and `[FALLBACK]` in **separate** `fail2ban` filters and jails so active-probing resistance on REALITY/ShadowTLS decoy ports is preserved:

- **`mihomo-auth`**: Strict jail for credential/handshake authentication failures (`[AUTH-FAIL]`, `maxretry = 5`).
- **`mihomo-fallback`**: Optional high-threshold anti-scanner burst protection (`[FALLBACK]`, `maxretry = 30`). Do **not** use low thresholds on REALITY/ShadowTLS decoy ports—aggressive banning on fallback paths creates an observable behavioral oracle against active probes and can drop legitimate decoy/probed handshakes.

#### `/etc/fail2ban/filter.d/mihomo-auth.conf`

Matches **only** `[AUTH-FAIL]` (both raw log lines and `logrus` `msg="..."` wrapped lines):

```ini
[Definition]
failregex = ^.*\[AUTH-FAIL\]\s+listener=\S+\s+proto=\S+\s+src=<HOST>(?:\s+reason=\S+)?(?:\s+suppressed=\d+)?(?:\s|"|$)
ignoreregex =
```

#### `/etc/fail2ban/filter.d/mihomo-fallback.conf`

Matches **only** `[FALLBACK]`:

```ini
[Definition]
failregex = ^.*\[FALLBACK\]\s+listener=\S+\s+proto=\S+\s+src=<HOST>(?:\s+suppressed=\d+)?(?:\s|"|$)
ignoreregex =
```

#### `/etc/fail2ban/jail.d/mihomo.local`

Choose the log backend and firewall chain for the host topology:

- **Journald containers (e.g., `gateway`)**: set `backend = systemd` and `journalmatch = CONTAINER_TAG=mihomo` (or the container's tag).
- **Host-networked (`network_mode: host`, e.g., `gateway`) or native systemd binary**: target `chain = INPUT`.
- **Docker bridge-mapped ports (`ports: ...`, e.g., container hosts)**: target `chain = DOCKER-USER`, because Docker DNATs published port traffic past `INPUT` into `FORWARD`/`DOCKER-USER`.

```ini
[mihomo-auth]
enabled      = true
filter       = mihomo-auth
# For journald containers (e.g., gateway):
backend      = systemd
journalmatch = CONTAINER_TAG=mihomo
# For file logs, use backend = auto and logpath = /var/log/mihomo/*.log instead.
port         = 1080
protocol     = tcp
maxretry     = 5
findtime     = 60
bantime      = 900
ignoreip     = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10
# Host network / native binary: INPUT; Docker bridge port-mapping (VPS): DOCKER-USER
chain        = INPUT

# Optional anti-scanner burst protection (NEVER use a low maxretry on REALITY/ShadowTLS decoy ports)
[mihomo-fallback]
enabled      = false
filter       = mihomo-fallback
backend      = systemd
journalmatch = CONTAINER_TAG=mihomo
port         = 443
protocol     = tcp
maxretry     = 30
findtime     = 60
bantime      = 300
ignoreip     = 127.0.0.1/8 ::1 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10
chain        = DOCKER-USER
```

### Dial-Time SSRF Guard on `type: direct`

For public ingress nodes that also permit direct egress or explicit LAN allowlists, `type: direct` proxies support zero-TOCTOU dial-time private-IP blocking:

```yaml
proxies:
  - name: DIRECT-PUBLIC
    type: direct
    deny-private: true
    allowed-private:
      - 192.168.10.0/24
      - 10.8.0.0/16
```

- When `deny-private: true`, non-public/special-use IPv4 & IPv6 destinations (RFC1918, loopback, link-local, CGNAT `100.64.0.0/10`, Fake-IP `198.18.0.0/15`, ULA `fc00::/7`, IPv4-mapped IPv6, etc.) are rejected right before `connect(2)` via `net.Dialer.Control` (defeating DNS rebinding) and on every outgoing UDP `WriteTo` packet, except CIDRs explicitly listed in `allowed-private`.
- Configuring `allowed-private` with `deny-private: false` or an invalid CIDR fails config parsing at startup.

---

## 3. Traffic Accounting (`GET /infra/traffic`)

Implemented in [`internal/infra/traffic.go`](internal/infra/traffic.go).

- **Monotonic atomic counters**: Hooked into connection start, upload/download byte accounting, and close so sub-second connections are never dropped between polling ticks.
- **Internal/nested exclusion**: Internal and nested connections (`C.INNER`, `dialer-proxy` outer legs, and internal DNS traffic) are automatically excluded to prevent double-counting.
- **Probe isolation**: Connections with `InName == "probe-in"` or `InUser` starting with `"probe-"` are recorded under `probe_outbounds` instead of `outbounds` and excluded from `daily` device/domain accounting.
- **Bounded cardinality & UTC midnight rotation**:
  - `inbound_users` is capped at `4096` `(listener, user)` keys.
  - `daily` retains `today` and `yesterday` (UTC `YYYY-MM-DD`), rotating seamlessly across UTC midnight even on long-lived connections.
  - Per-day `devices` are capped at `1024` (overflowing into `_other`), and per-day `(src_ip, domain, outbound)` `domains` entries are hard-capped at `4096` (overflowing into `domain: "_other"`). Domains are normalized to eTLD+1 (or IP literal).

### Response JSON Contract

```json
{
  "started_at": "2026-12-19T00:00:00.000000000Z",
  "timestamp": "2026-12-19T03:00:00.123456789Z",
  "outbounds": {
    "node-a": {
      "upload_bytes": 1048576,
      "download_bytes": 8388608,
      "udp_upload_bytes": 4096,
      "udp_download_bytes": 8192,
      "connections_started": 120,
      "connections_ended": 115,
      "active_connections": 5,
      "ended_received": 110,
      "ended_missing": 3,
      "ended_no_upload": 2,
      "waiting_gt_3s": 0,
      "waiting_gt_10s": 0,
      "bidirectional_active": 4,
      "recent_10s_active": 5,
      "first_response": {
        "bounds": [0.05, 0.1, 0.25, 0.5, 1, 2, 3, 5, 10, 30, 60],
        "buckets": [12, 48, 95, 108, 110, 110, 110, 110, 110, 110, 110],
        "count": 110,
        "sum_seconds": 14.25
      }
    }
  },
  "probe_outbounds": {
    "node-a": { "...": "same OutboundTrafficSnapshot schema (omitted when empty)" }
  },
  "inbound_users": [
    {
      "listener": "socks-public",
      "user": "alice",
      "upload_bytes": 524288,
      "download_bytes": 4194304,
      "connections_total": 60
    }
  ],
  "daily": {
    "2026-12-19": {
      "devices": {
        "192.168.1.50": {
          "upload_bytes": 524288,
          "download_bytes": 4194304,
          "connections": 60
        }
      },
      "domains": [
        {
          "src_ip": "192.168.1.50",
          "domain": "example.com",
          "outbound": "node-a",
          "upload_bytes": 102400,
          "download_bytes": 512000,
          "connections": 12
        }
      ]
    }
  }
}
```

---

## 4. UDP `natTable` Listener Isolation

Implemented in [`constant/adapters.go`](constant/adapters.go).

- `NewPacketAdapter` scopes UDP NAT table keys by listener identity (`Type`, `InName`, `InIP`, `InPort`) for non-`TPROXY` listeners (`TUNNEL`, `SOCKS5`, `REDIR`, `TUN`, etc.), preventing session collisions when multiple listeners share the same client source address/port.
- `TPROXY` preserves `Key() == LocalAddr().String()` so existing `RangeForLocalConn` cleanup behavior stays intact.

---

## 5. `skip-auth-prefixes` Passwordless `IN-USER` & SOCKS5 `UDP ASSOCIATE`

Implemented across HTTP, SOCKS5, and mixed listeners (`listener/http/`, `listener/socks/`, `transport/socks5/`, `listener/mixed/`).

- **Passwordless `IN-USER`**: When anonymous/skip-auth (`allowAnonymous` / `skip-auth-prefixes`) is enabled, clients presenting a configured passwordless user (`Pass == ""`) via HTTP `Proxy-Authorization` or SOCKS5 username/password auth populate `Metadata.InUser` for traffic accounting and rule matching. Unknown users, unsupported schemes, or malformed credentials still fail (`403` / auth failure), and HTTP keep-alive connections revalidate credentials on every request.
- **Authenticated SOCKS5 `UDP ASSOCIATE`**: Preserves the authenticated `InUser` from the controlling TCP `UDP ASSOCIATE` handshake onto associated UDP packet metadata.
