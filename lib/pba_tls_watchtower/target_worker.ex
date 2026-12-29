defmodule PbaTlsWatchtower.TargetWorker do
  @moduledoc """
  Isolated OTP GenServer responsible for monitoring a single TLS target.

  Registered uniquely by canonical `target_id` inside `WatchRegistry`, uses
  jittered polling intervals to avoid thundering-herd spikes, and writes atomic
  observations into `StateTable`. If this process crashes, `TargetSupervisor`
  restarts ONLY this worker while sibling target workers remain untouched.
  """

  use GenServer, restart: :permanent

  require Logger

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TlsInspector

  @default_registry PbaTlsWatchtower.WatchRegistry

  def start_link(opts) when is_list(opts) do
    target_id = Keyword.fetch!(opts, :target_id)
    registry = Keyword.get(opts, :registry, @default_registry)
    GenServer.start_link(__MODULE__, opts, name: via_tuple(target_id, registry))
  end

  @spec via_tuple(String.t(), atom()) :: {:via, Registry, {atom(), String.t()}}
  def via_tuple(target_id, registry \\ @default_registry) do
    {:via, Registry, {registry, target_id}}
  end

  @spec poll_now(pid(), pos_integer()) :: {:ok, map()} | {:error, term()}
  def poll_now(pid, timeout \\ 10_000) when is_pid(pid) do
    GenServer.call(pid, :poll_now, timeout)
  end

  @impl true
  def init(opts) do
    target_id = Keyword.fetch!(opts, :target_id)
    state_table = Keyword.get(opts, :state_table, StateTable.state_table())
    restart_table = Keyword.get(opts, :restart_table, StateTable.restart_table())
    inspector = Keyword.get(opts, :inspector, &TlsInspector.inspect_target/2)

    interval_ms =
      Keyword.get(
        opts,
        :poll_interval_ms,
        Application.get_env(:pba_tls_watchtower, :poll_interval_ms, 300_000)
      )

    jitter_ms =
      Keyword.get(
        opts,
        :poll_jitter_ms,
        Application.get_env(:pba_tls_watchtower, :poll_jitter_ms, 30_000)
      )

    initial_delay_ms =
      Keyword.get(
        opts,
        :initial_delay_ms,
        if(target_id == PbaTlsWatchtower.synthetic_target_id(), do: 25, else: 100 + :rand.uniform(400))
      )

    {restart_count, boot_count} = StateTable.record_worker_boot(target_id, self(), restart_table)
    started_at = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    StateTable.update_worker_meta(
      target_id,
      %{
        target_id: target_id,
        worker_pid: inspect(self()),
        restart_count: restart_count,
        boot_count: boot_count,
        worker_started_at: started_at
      },
      state_table
    )

    state = %{
      target_id: target_id,
      state_table: state_table,
      restart_table: restart_table,
      inspector: inspector,
      interval_ms: max(1_000, interval_ms),
      jitter_ms: max(1, jitter_ms),
      restart_count: restart_count,
      boot_count: boot_count,
      worker_started_at: started_at,
      timer_ref: nil
    }

    timer_ref = Process.send_after(self(), :poll, initial_delay_ms)
    {:ok, %{state | timer_ref: timer_ref}}
  end

  @impl true
  def handle_info(:poll, state) do
    _ = run_inspection(state)
    next_delay = state.interval_ms + :rand.uniform(state.jitter_ms)
    timer_ref = Process.send_after(self(), :poll, next_delay)
    {:noreply, %{state | timer_ref: timer_ref}}
  end

  @impl true
  def handle_call(:poll_now, _from, state) do
    result = run_inspection(state)
    {:reply, result, state}
  end

  defp run_inspection(state) do
    worker_meta = %{
      worker_pid: inspect(self()),
      restart_count: state.restart_count,
      boot_count: state.boot_count,
      worker_started_at: state.worker_started_at
    }

    try do
      case state.inspector.(state.target_id, []) do
        {:ok, observation} ->
          merged = Map.merge(observation, worker_meta)
          StateTable.put_snapshot(state.target_id, merged, state.state_table)
          {:ok, merged}

        {:error, reason} ->
          record_poll_error(state, worker_meta, reason)
      end
    rescue
      err ->
        Logger.warning("Unexpected exception polling #{state.target_id}: #{Exception.message(err)}")
        record_poll_error(state, worker_meta, :inspection_exception)
    end
  end

  defp record_poll_error(state, worker_meta, reason) do
    Logger.warning("TLS poll failed for #{state.target_id}: #{inspect(reason)}")
    checked_at = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    err_snapshot =
      Map.merge(
        %{
          target_id: state.target_id,
          host: state.target_id,
          port: 443,
          synthetic: false,
          status: "error",
          error_reason: PbaTlsWatchtower.sanitize_text(inspect(reason), 96),
          grade: "F",
          score: 0,
          cnsa20_status: "unreachable",
          checked_at: checked_at
        },
        worker_meta
      )

    StateTable.put_snapshot(state.target_id, err_snapshot, state.state_table)
    {:error, reason}
  end
end
