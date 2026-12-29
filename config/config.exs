import Config

config :logger,
  level: :info

config :pba_tls_watchtower,
  bind_host: "127.0.0.1",
  port: 8080,
  base_path: "",
  trust_proxy: false,
  trusted_proxy_cidrs: ["127.0.0.0/8", "::1/128"],
  trust_cf_connecting_ip: false,
  demo_fault_probe: true,
  allow_custom_ports: false,
  start_http: true,
  seed_targets: true,
  poll_interval_ms: 300_000,
  poll_jitter_ms: 30_000,
  probe_timeout_ms: 4_000,
  fault_cooldown_ms: 3_000,
  max_outbound_probes: 8,
  max_targets: 64,
  allowed_origins: [],
  umami_script_url: "",
  umami_website_id: "",
  default_targets: [
    "purposebuiltautomation.com:443",
    "patricklarsen.net:443",
    "cloudflare.com:443",
    "synthetic://expired-rsa1024-demo"
  ]

if config_env() == :test do
  import_config "test.exs"
end
