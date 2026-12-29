defmodule PbaTlsWatchtower.FleetSupervisor do
  @moduledoc """
  `:rest_for_one` OTP subtree pairing `TargetSupervisor` with `TargetSeeder`.

  If `TargetSupervisor` ever restarts, `:rest_for_one` automatically restarts
  `TargetSeeder` right behind it so the configured TLS monitoring fleet is
  re-seeded without manual intervention, while sibling top-level processes
  (`StateTable`, `WatchRegistry`, `HttpServer`) remain completely untouched.
  """

  use Supervisor

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    Supervisor.start_link(__MODULE__, opts, name: name)
  end

  @impl true
  def init(opts) do
    seed_targets? =
      Keyword.get(opts, :seed_targets, Application.get_env(:pba_tls_watchtower, :seed_targets, true))

    target_sup_opts = Keyword.get(opts, :target_supervisor_opts, [])
    seeder_opts = Keyword.get(opts, :seeder_opts, [])

    children =
      [{PbaTlsWatchtower.TargetSupervisor, target_sup_opts}] ++
        if(seed_targets?, do: [{PbaTlsWatchtower.TargetSeeder, seeder_opts}], else: [])

    Supervisor.init(children, strategy: :rest_for_one, max_restarts: 5, max_seconds: 30)
  end
end
