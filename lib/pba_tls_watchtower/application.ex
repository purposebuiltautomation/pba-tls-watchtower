defmodule PbaTlsWatchtower.Application do
  @moduledoc """
  Top-level OTP supervision tree for `pba_tls_watchtower`.

  Supervision order guarantees:
  1. `StateTable` owns ETS state tables independently of any `TargetWorker`.
  2. `RateLimiter` owns isolated read/write rate-limit ETS buckets, outbound
     probe concurrency cap, and global fault-probe cooldown lock.
  3. `WatchRegistry` indexes workers uniquely by canonical `target_id`.
  4. `FleetSupervisor` (`:rest_for_one`) supervises `TargetSupervisor` followed
     by `TargetSeeder` so any `TargetSupervisor` restart auto-reseeds the fleet.
  5. `HttpTaskSupervisor` bounds concurrent HTTP socket handlers (`<= 64`).
  6. `HttpServer` serves the API and zero-overflow UI.
  """

  use Application

  @impl true
  def start(_type, _args) do
    PbaTlsWatchtower.Config.apply_env!()

    start_http? = Application.get_env(:pba_tls_watchtower, :start_http, true)
    seed_targets? = Application.get_env(:pba_tls_watchtower, :seed_targets, true)

    base_children = [
      PbaTlsWatchtower.StateTable,
      PbaTlsWatchtower.RateLimiter,
      {Registry, keys: :unique, name: PbaTlsWatchtower.WatchRegistry},
      {PbaTlsWatchtower.FleetSupervisor, seed_targets: seed_targets?},
      {Task.Supervisor, name: PbaTlsWatchtower.HttpTaskSupervisor, max_children: 64}
    ]

    http_children = if start_http?, do: [PbaTlsWatchtower.HttpServer], else: []
    children = base_children ++ http_children

    opts = [strategy: :one_for_one, name: PbaTlsWatchtower.Supervisor, max_restarts: 5, max_seconds: 10]
    Supervisor.start_link(children, opts)
  end
end
