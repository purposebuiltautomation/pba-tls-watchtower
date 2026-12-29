# pba-tls-watchtower v0.1.0 (Elixir 1.18 / Erlang OTP 27)

Zero-credential, zero-Hex-dependency Elixir/OTP Edge & TLS Expiry Watchtower with NIST Post-Quantum Cryptography (`X25519MLKEM768`) hybrid key-exchange probing, live `DynamicSupervisor` fault-isolation proof, dry-run alert formatting (`ntfy` / Slack / JSON), and CycloneDX 1.6 CBOM export.

## Architecture (Pure BEAM / OTP)

`pba-tls-watchtower` uses **zero external Hex packages** and builds directly on Elixir 1.18 (`JSON` stdlib) and Erlang/OTP 27 (`:ssl`, `:public_key`, `:crypto`, `:ets`, `:gen_tcp`, `Registry`, `DynamicSupervisor`):

- `PbaTlsWatchtower.Application`: top-level `:one_for_one` OTP Supervisor.
- `PbaTlsWatchtower.StateTable`: dedicated ETS table owner (`read_concurrency: true`, bounded `<= 64` targets) preserving snapshots and atomic per-target restart counters independently of worker crashes.
- `PbaTlsWatchtower.WatchRegistry`: `Registry` (`keys: :unique`) indexing monitored targets by canonical `host:port` so crash-restarted workers re-register cleanly with zero stale PIDs.
- `PbaTlsWatchtower.FleetSupervisor`: `:rest_for_one` subtree pairing `TargetSupervisor` (`DynamicSupervisor`) with `TargetSeeder` so any supervisor restart automatically re-seeds the monitored fleet.
- `PbaTlsWatchtower.TargetWorker`: jittered polling loop (`interval_ms + :rand.uniform(jitter_ms)`) running SSRF-pinned `:ssl` X.509 inspection (hard `<= 24 KiB` DER cap, `max_handshake_size: 32_768`, shared monotonic deadline `<= 5s`) plus pure-Elixir TLS 1.3 `PqcProbe` (`X25519MLKEM768` `0x11EC` HelloRetryRequest detection).
- `PbaTlsWatchtower.FaultProbe`: bounded fault-isolation verifier (`Process.exit(pid, :simulated_fault)` on the safe offline synthetic worker only, validated before acquiring a serialized 3s global in-flight lock/cooldown) returning an auditable JSON proof of `old_pid -> new_pid`, recovery latency in ms, incremented ETS restart count, and unchanged sibling PIDs.
- `PbaTlsWatchtower.CbomExporter`: CycloneDX 1.6 CBOM JSON exporter validated for direct cross-tool diffing inside `pba-cbom-diff`.
- `PbaTlsWatchtower.AlertFormatter`: metadata-only dry-run alert payload generator (`ntfy`, `slack`, `json`) with strict SSRF webhook validation.
- `PbaTlsWatchtower.HttpServer` + `HttpParser`: strictly bounded pure `:gen_tcp` HTTP/1.1 server (`<= 8 KiB` headers, `<= 32 KiB` body, shared `5s` monotonic slowloris deadline, `<= 64` concurrent sockets via `Task.Supervisor`, `<= 8` concurrent outbound probes, isolated read/write ETS rate-limit tables with IPv6 `/64` normalization, trusted-proxy CIDR enforcement via `PBA_TRUSTED_PROXY_CIDRS`, per-request CSP nonces, strict `Origin` / `PBA_ALLOWED_ORIGINS` enforcement, and opt-in `PBA_UMAMI_SCRIPT_URL` / `PBA_UMAMI_WEBSITE_ID`).

## Quickstart (Container / Podman)

```bash
podman build -f Containerfile -t localhost/pba-tls-watchtower:v0.1.0 .

podman run --rm -p 127.0.0.1:8080:8080 \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --memory=256m \
  localhost/pba-tls-watchtower:v0.1.0
```

Open `http://127.0.0.1:8080/` or query the JSON API:

```bash
curl -s http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/api/targets
curl -s http://127.0.0.1:8080/api/cbom > watchtower.cbom.json
curl -s -X POST http://127.0.0.1:8080/api/fault-test \
  -H 'Content-Type: application/json' \
  -d '{"target_id":"synthetic://expired-rsa1024-demo"}'
```

## Security Posture

- **Fail-Closed SSRF & DNS-Rebinding Pinning:** Rejects IP literals, internal/container TLDs (`.local`, `.internal`, `.localhost`, `.home.arpa`, `.podman`, `.docker`, `.svc`, `.cluster`, `.home`, `.private`, `.consul`, `.localnet`), non-443 ports (public mode), IPv4 private/loopback/link-local/CGNAT/multicast/reserved ranges, and all non-Global-Unicast IPv6 addresses (`::1`, `fc00::/7`, `fe80::/10`, `::ffff:0:0/96`, `64:ff9b::/96`, `2002::/16`, `2001::/32`, `3fff::/20`). Resolves A + AAAA records within a bounded `<= 2s` deadline, verifies every record (`<= 32`), and pins the verified IP tuple for both `:ssl.connect` and `PqcProbe`.
- **Zero Credentials & Metadata-Only Telemetry:** Never stores private keys, certificates with secrets, or webhook auth tokens. Standalone containers emit zero third-party analytics unless `PBA_UMAMI_SCRIPT_URL` and `PBA_UMAMI_WEBSITE_ID` are explicitly configured.
- **Read-Only Container Execution:** Boots cleanly under `--read-only --cap-drop=ALL --security-opt=no-new-privileges:true --memory=256m` with `RELEASE_DISTRIBUTION=none` and zero writable paths required.

## Running Tests

```bash
podman run --rm -v "$(pwd):/work:Z" -w /work docker.io/library/elixir:1.18-otp-27-alpine \
  sh -c "MIX_ENV=test mix test --trace"
```

## License

Apache License 2.0. Copyright 2026 Purpose Built Automation LLC.
