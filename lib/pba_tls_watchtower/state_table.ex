defmodule PbaTlsWatchtower.StateTable do
  @moduledoc """
  OTP GenServer owning the `:public` read-concurrency ETS tables for monitored
  TLS target snapshots and per-target supervisor restart counters.

  Keeping ETS ownership inside a dedicated top-level sibling process means
  individual `TargetWorker` crashes NEVER lose historical observations or
  restart counts.
  """

  use GenServer

  @state_table :pba_tls_watchtower_state
  @restart_table :pba_tls_watchtower_restarts
  @default_max_targets 64

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @spec state_table() :: atom()
  def state_table, do: @state_table

  @spec restart_table() :: atom()
  def restart_table, do: @restart_table

  @spec max_targets() :: pos_integer()
  def max_targets do
    Application.get_env(:pba_tls_watchtower, :max_targets, @default_max_targets)
  end

  @doc """
  Records a worker boot in ETS and returns `{restart_count, boot_count}`.
  First boot yields `restart_count = 0`; each supervisor crash-restart
  increments `restart_count` atomically.
  """
  @spec record_worker_boot(String.t(), pid(), atom()) :: {non_neg_integer(), pos_integer()}
  def record_worker_boot(target_id, pid, r_table \\ @restart_table)
      when is_binary(target_id) and is_pid(pid) do
    boot_count =
      :ets.update_counter(
        r_table,
        target_id,
        {2, 1},
        {target_id, 0, nil, nil}
      )

    now_iso = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()
    :ets.update_element(r_table, target_id, [{3, inspect(pid)}, {4, now_iso}])
    {max(0, boot_count - 1), boot_count}
  end

  @doc """
  Atomically inserts or updates a target snapshot in ETS while enforcing the
  configured maximum target capacity (`<= 64`).
  """
  @spec put_snapshot(String.t(), map(), atom()) :: :ok | {:error, :max_targets_reached}
  def put_snapshot(target_id, snapshot, table \\ @state_table)
      when is_binary(target_id) and is_map(snapshot) do
    exists? = :ets.member(table, target_id)
    cap = max_targets()

    if exists? or :ets.info(table, :size) < cap do
      :ets.insert(table, {target_id, snapshot})
      :ok
    else
      {:error, :max_targets_reached}
    end
  end

  @doc """
  Updates only the worker metadata (PID, restart count, last_boot_at) while
  preserving any existing TLS observation snapshot across worker restarts.
  """
  @spec update_worker_meta(String.t(), map(), atom()) :: :ok | {:error, :max_targets_reached}
  def update_worker_meta(target_id, meta, table \\ @state_table)
      when is_binary(target_id) and is_map(meta) do
    base =
      case :ets.lookup(table, target_id) do
        [{^target_id, existing}] when is_map(existing) -> existing
        _ -> %{target_id: target_id, status: "initializing"}
      end

    put_snapshot(target_id, Map.merge(base, meta), table)
  end

  @spec get(String.t(), atom()) :: {:ok, map()} | :error
  def get(target_id, table \\ @state_table) when is_binary(target_id) do
    case :ets.lookup(table, target_id) do
      [{^target_id, snap}] -> {:ok, snap}
      _ -> :error
    end
  end

  @spec list_all(atom()) :: [map()]
  def list_all(table \\ @state_table) do
    table
    |> :ets.tab2list()
    |> Enum.map(fn {_id, snap} -> snap end)
    |> Enum.sort_by(fn snap ->
      # Sort live targets first alphabetically, synthetic demo target cleanly last
      {if(Map.get(snap, :synthetic, false), do: 1, else: 0), Map.get(snap, :target_id, "")}
    end)
  end

  @spec count(atom()) :: non_neg_integer()
  def count(table \\ @state_table) do
    :ets.info(table, :size)
  end

  @spec restart_count(String.t(), atom()) :: non_neg_integer()
  def restart_count(target_id, r_table \\ @restart_table) when is_binary(target_id) do
    case :ets.lookup(r_table, target_id) do
      [{^target_id, boots, _pid, _ts}] when is_integer(boots) -> max(0, boots - 1)
      _ -> 0
    end
  end

  @spec boot_count(String.t(), atom()) :: non_neg_integer()
  def boot_count(target_id, r_table \\ @restart_table) when is_binary(target_id) do
    case :ets.lookup(r_table, target_id) do
      [{^target_id, boots, _pid, _ts}] when is_integer(boots) -> boots
      _ -> 0
    end
  end

  @spec reset(atom(), atom()) :: :ok
  def reset(table \\ @state_table, r_table \\ @restart_table) do
    :ets.delete_all_objects(table)
    :ets.delete_all_objects(r_table)
    :ok
  end

  @impl true
  def init(opts) do
    s_table = Keyword.get(opts, :state_table, @state_table)
    r_table = Keyword.get(opts, :restart_table, @restart_table)

    :ets.new(s_table, [:named_table, :set, :public, read_concurrency: true, write_concurrency: true])
    :ets.new(r_table, [:named_table, :set, :public, read_concurrency: true, write_concurrency: true])

    {:ok, %{state_table: s_table, restart_table: r_table}}
  end
end
