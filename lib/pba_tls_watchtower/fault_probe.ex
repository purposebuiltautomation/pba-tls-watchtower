defmodule PbaTlsWatchtower.FaultProbe do
  @moduledoc """
  Bounded live OTP fault-isolation verifier.

  Terminates a single `TargetWorker` process via `Process.exit(pid, :simulated_fault)`,
  waits for `TargetSupervisor` (`DynamicSupervisor`) to respawn the worker and
  re-register its new PID in `WatchRegistry`, increments its ETS restart count,
  and proves that every sibling worker kept its exact original BEAM PID.
  """

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetSupervisor

  @default_registry PbaTlsWatchtower.WatchRegistry
  @max_wait_ms 2_000

  @spec run(String.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def run(target_id \\ PbaTlsWatchtower.synthetic_target_id(), opts \\ []) do
    allow_non_synthetic = Keyword.get(opts, :allow_non_synthetic, false)
    registry = Keyword.get(opts, :registry, @default_registry)
    state_table = Keyword.get(opts, :state_table, StateTable.state_table())
    restart_table = Keyword.get(opts, :restart_table, StateTable.restart_table())

    demo_enabled? =
      Keyword.get(
        opts,
        :demo_fault_probe,
        Application.get_env(:pba_tls_watchtower, :demo_fault_probe, true)
      )

    cond do
      not demo_enabled? ->
        {:error, :fault_probe_disabled}

      target_id != PbaTlsWatchtower.synthetic_target_id() and not allow_non_synthetic ->
        {:error, :only_synthetic_target_allowed}

      true ->
        execute_fault_isolation_proof(target_id, registry, state_table, restart_table)
    end
  end

  defp execute_fault_isolation_proof(target_id, registry, state_table, restart_table) do
    case Registry.lookup(registry, target_id) do
      [{old_pid, _}] when is_pid(old_pid) ->
        siblings_before = snapshot_siblings(registry, target_id)
        prev_boots = StateTable.boot_count(target_id, restart_table)

        t0_us = System.monotonic_time(:microsecond)
        Process.exit(old_pid, :simulated_fault)

        case wait_for_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us) do
          {:ok, new_pid, new_restarts, latency_ms} ->
            siblings_after = snapshot_siblings(registry, target_id)
            siblings_unchanged = siblings_before == siblings_after

            sibling_report =
              Enum.map(siblings_after, fn {sid, pid_str} ->
                %{
                  target_id: sid,
                  pid_before: Map.get(siblings_before, sid),
                  pid_after: pid_str,
                  unchanged: Map.get(siblings_before, sid) == pid_str
                }
              end)
              |> Enum.sort_by(& &1.target_id)

            proof = %{
              schema: "OtpFaultIsolationProof.v1",
              target_id: target_id,
              old_pid: inspect(old_pid),
              new_pid: inspect(new_pid),
              pid_changed: old_pid != new_pid,
              restart_count: new_restarts,
              recovery_latency_ms: latency_ms,
              siblings_unchanged: siblings_unchanged,
              sibling_count: map_size(siblings_after),
              sibling_pids: sibling_report,
              verified_at: DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
            }

            receipt_sha256 =
              PbaTlsWatchtower.sha256_canonical(Map.drop(proof, [:verified_at]))

            {:ok, Map.put(proof, :receipt_sha256, receipt_sha256)}

          {:error, reason} ->
            {:error, reason}
        end

      _ ->
        {:error, :target_worker_not_found}
    end
  end

  defp snapshot_siblings(registry, excluded_target_id) do
    registry
    |> TargetSupervisor.list_workers()
    |> Enum.reject(&(&1.target_id == excluded_target_id))
    |> Map.new(fn %{target_id: id, pid: pid_str} -> {id, pid_str} end)
  end

  defp wait_for_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us) do
    deadline_us = t0_us + @max_wait_ms * 1_000
    poll_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us, deadline_us)
  end

  defp poll_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us, deadline_us) do
    now_us = System.monotonic_time(:microsecond)

    if now_us > deadline_us do
      {:error, :respawn_timeout}
    else
      case Registry.lookup(registry, target_id) do
        [{new_pid, _}] when new_pid != old_pid ->
          with true <- Process.alive?(new_pid),
               {:ok, snap} <- StateTable.get(target_id, state_table),
               true <- Map.get(snap, :worker_pid) == inspect(new_pid),
               boots when is_integer(boots) and boots > prev_boots <-
                 Map.get(snap, :boot_count, 0) do
            restarts = Map.get(snap, :restart_count, max(0, boots - 1))
            latency_ms = Float.round((now_us - t0_us) / 1_000.0, 2)
            {:ok, new_pid, restarts, latency_ms}
          else
            _ ->
              Process.sleep(2)
              poll_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us, deadline_us)
          end

        _ ->
          Process.sleep(2)
          poll_respawn(target_id, old_pid, prev_boots, registry, state_table, t0_us, deadline_us)
      end
    end
  end
end
