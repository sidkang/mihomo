# Mihomo (Infra Fork)

Custom build of `metacubex/mihomo` (`v1.19.33` base) adding minimal, low-intrusion modules under `internal/infra/` and targeted listener/NAT fixes:
- **`weighted` Load-Balance**: Dynamic percentage weights via YAML `weights:` and `PUT /proxies/{name}/weights` on the external controller Unix/HTTP API, preserving active connections and failing closed (`empty-fallback`) when all weights are zero.
- **Security Audit Log & Cooldown**: Rate-limited `warning` log lines (`[AUTH-FAIL]` and `[FALLBACK]`) with normalized client `src=<ip>` for `fail2ban`, optional `proxy-protocol: true` on listeners, and optional bounded in-memory `Accept()` cooldown that never blocks loopback or private/RFC1918/CGNAT ranges.
- **Traffic Accounting (`/infra/traffic`)**: Monotonic atomic TCP+UDP byte and connection counters hooked into `tunnel/statistic` (zero loss for sub-second connections), broken down by outbound proxy, inbound listener user (`IN-USER`), and bounded daily `(src_ip, domain)` pairs, cleanly separating probe traffic.
- **UDP `natTable` Listener Isolation**: `NewPacketAdapter` scopes UDP NAT keys by listener identity (`Type`, `InName`, `InIP`, `InPort`) except `TPROXY`, preventing multi-listener UDP session collisions.
- **`skip-auth-prefixes` Passwordless `IN-USER` & SOCKS5 `UDP ASSOCIATE`**: Allows passwordless users (empty password) to populate `IN-USER` when anonymous/skip-auth is enabled (while rejecting unknown users and revalidating keep-alive requests), and propagates authenticated `InUser` across SOCKS5 `UDP ASSOCIATE` packets.

## Rules

- Use `jj` rather than `git` (colocated `.jj` repo; `upstream` tracks `https://github.com/MetaCubeX/mihomo.git`, `origin` tracks `https://github.com/sidkang/mihomo.git`). Do not push unless instructed by the user.
- Container images publish to `ghcr.io/sidkang/mihomo`, and static Linux binaries (`mihomo-linux-amd64.gz`, `mihomo-linux-arm64.gz`, `SHA256SUMS`) publish to GitHub Releases.
- Keep core logic inside `internal/infra/` with minimal hooks in upstream packages so `jj rebase` onto newer upstream tags stays trivial.
- Never log secrets, passwords, UUIDs, tokens, or normal user traffic destinations in `[AUTH-FAIL]` / `[FALLBACK]` audit lines.
- Verify all changes with `go test -race ./internal/infra/... ./adapter/outboundgroup/... ./hub/route/... ./constant/... ./listener/tunnel/... ./transport/socks4/... ./transport/socks5/... ./listener/socks/... ./listener/http/... ./listener/mixed/...` and cross-compile verification (`GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -tags with_gvisor .`).
