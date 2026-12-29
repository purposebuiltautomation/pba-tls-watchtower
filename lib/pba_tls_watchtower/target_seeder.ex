defmodule PbaTlsWatchtower.TargetSeeder do
  @moduledoc """
  Transient boot task that seeds default monitored targets into
  `TargetSupervisor` without blocking OTP application startup. Runs under
  `FleetSupervisor` (`:rest_for_one`) so any `TargetSupervisor` restart
  automatically re-runs seeding.
  """

  use Task, restart: :transient

  require Logger

  alias PbaTlsWatchtower.TargetSupervisor

  def start_link(opts \\ []) do
    Task.start_link(__MODULE__, :run, [opts])
  end

  def run(opts \\ []) do
    targets =
      Keyword.get(opts, :targets, Application.get_env(:pba_tls_watchtower, :default_targets, []))

    target_opts = Keyword.get(opts, :target_opts, [])

    Enum.each(targets, fn target ->
      case TargetSupervisor.start_target(target, target_opts) do
        {:ok, _pid} ->
          :ok

        {:error, reason} ->
          Logger.warning("Skipping seeded target #{target}: #{inspect(reason)}")
      end
    end)
  end
end
