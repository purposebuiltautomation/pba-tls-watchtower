import Config

config :logger, level: :warning

config :pba_tls_watchtower,
  load_env: false,
  start_http: false,
  seed_targets: false,
  demo_fault_probe: true,
  poll_interval_ms: 60_000,
  poll_jitter_ms: 1_000,
  probe_timeout_ms: 2_000,
  fault_cooldown_ms: 3_000,
  max_outbound_probes: 8
