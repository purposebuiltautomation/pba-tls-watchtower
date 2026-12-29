defmodule PbaTlsWatchtower.RateLimiter do
  @moduledoc """
  Bounded ETS fixed-window rate limiter with isolated read vs. write bucket
  tables, throttled on-demand expired-bucket pruning, an atomic outbound probe
  concurrency semaphore, and a serialized global fault-probe lock + cooldown.
  """

  use GenServer

  @read_table :pba_tls_watchtower_rl_read
  @write_table :pba_tls_watchtower_rl_write
  @meta_table :pba_tls_watchtower_rl_meta
  @max_read_buckets 4_096
  @max_write_buckets 2_048
  @prune_interval_ms 60_000
  @on_demand_prune_throttle_ms 2_000

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @spec read_table() :: atom()
  def read_table, do: @read_table

  @spec write_table() :: atom()
  def write_table, do: @write_table

  @doc """
  Checks and consumes one unit for `{scope, client_key}` within `window_ms`.
  Isolates `:read` buckets from write scopes (`:inspect`, `:fault_test`,
  `:alert_preview`) so read floods can never starve or lock out write limits.
  Performs throttled on-demand expired-bucket pruning before rejecting on cap.
  """
  @spec check(atom(), String.t(), pos_integer(), pos_integer(), keyword()) ::
          :ok | {:error, :rate_limited}
  def check(scope, client_key, limit, window_ms, opts \\ [])
      when is_atom(scope) and is_binary(client_key) and limit > 0 and window_ms > 0 do
    {table, cap} = table_and_cap(scope, opts)
    meta_table = Keyword.get(opts, :meta_table, @meta_table)
    now_ms = System.monotonic_time(:millisecond)
    window_id = div(now_ms, window_ms)
    bucket_key = {scope, client_key, window_id}

    saturated? =
      if not :ets.member(table, bucket_key) and :ets.info(table, :size) >= cap do
        maybe_prune_on_demand(table, meta_table, now_ms)
        :ets.info(table, :size) >= cap
      else
        false
      end

    if saturated? do
      {:error, :rate_limited}
    else
      count =
        :ets.update_counter(
          table,
          bucket_key,
          {2, 1},
          {bucket_key, 0, now_ms + window_ms}
        )

      if count <= limit, do: :ok, else: {:error, :rate_limited}
    end
  end

  @doc """
  Acquires an outbound network probe slot (bounded default `<= 8` concurrent
  probes) using an atomic ETS counter. Callers MUST invoke
  `release_outbound_slot/1` inside a `try/after` block when `:ok` is returned.
  """
  @spec acquire_outbound_slot(pos_integer(), atom()) :: :ok | {:error, :outbound_saturated}
  def acquire_outbound_slot(max_slots \\ 8, meta_table \\ @meta_table)
      when is_integer(max_slots) and max_slots > 0 do
    current = :ets.update_counter(meta_table, :outbound_inflight, {2, 1}, {:outbound_inflight, 0})

    if current <= max_slots do
      :ok
    else
      :ets.update_counter(meta_table, :outbound_inflight, {2, -1, 0, 0}, {:outbound_inflight, 0})
      {:error, :outbound_saturated}
    end
  end

  @spec release_outbound_slot(atom()) :: :ok
  def release_outbound_slot(meta_table \\ @meta_table) do
    :ets.update_counter(meta_table, :outbound_inflight, {2, -1, 0, 0}, {:outbound_inflight, 0})
    :ok
  end

  @doc """
  Atomically acquires the single in-flight fault-probe lock and checks global
  cooldown (`>= cooldown_ms` since the previous fault proof completed).
  Callers MUST invoke `release_fault_lock/1` in `try/after` when `:ok` returns.
  """
  @spec acquire_fault_lock(non_neg_integer(), GenServer.server()) ::
          :ok | {:error, :cooldown_active}
  def acquire_fault_lock(cooldown_ms \\ 3_000, server \\ __MODULE__) do
    GenServer.call(server, {:acquire_fault_lock, cooldown_ms})
  end

  @spec release_fault_lock(GenServer.server()) :: :ok
  def release_fault_lock(server \\ __MODULE__) do
    GenServer.call(server, :release_fault_lock)
  end

  @spec reset(GenServer.server()) :: :ok
  def reset(server \\ __MODULE__) do
    GenServer.call(server, :reset)
  end

  @impl true
  def init(opts) do
    r_tbl = Keyword.get(opts, :read_table, @read_table)
    w_tbl = Keyword.get(opts, :write_table, @write_table)
    m_tbl = Keyword.get(opts, :meta_table, @meta_table)

    :ets.new(r_tbl, [:named_table, :set, :public, write_concurrency: true])
    :ets.new(w_tbl, [:named_table, :set, :public, write_concurrency: true])
    :ets.new(m_tbl, [:named_table, :set, :public, write_concurrency: true])
    :ets.insert(m_tbl, {:outbound_inflight, 0})

    Process.send_after(self(), :prune, @prune_interval_ms)

    {:ok,
     %{
       read_table: r_tbl,
       write_table: w_tbl,
       meta_table: m_tbl,
       fault_in_flight: false,
       last_fault_completed_ms: nil
     }}
  end

  @impl true
  def handle_call({:acquire_fault_lock, cooldown_ms}, _from, state) do
    now_ms = System.monotonic_time(:millisecond)

    cooldown_ok? =
      case state.last_fault_completed_ms do
        nil -> true
        last -> now_ms - last >= cooldown_ms
      end

    if not state.fault_in_flight and cooldown_ok? do
      {:reply, :ok, %{state | fault_in_flight: true}}
    else
      {:reply, {:error, :cooldown_active}, state}
    end
  end

  def handle_call(:release_fault_lock, _from, state) do
    now_ms = System.monotonic_time(:millisecond)
    {:reply, :ok, %{state | fault_in_flight: false, last_fault_completed_ms: now_ms}}
  end

  def handle_call(:reset, _from, state) do
    :ets.delete_all_objects(state.read_table)
    :ets.delete_all_objects(state.write_table)
    :ets.delete_all_objects(state.meta_table)
    :ets.insert(state.meta_table, {:outbound_inflight, 0})
    {:reply, :ok, %{state | fault_in_flight: false, last_fault_completed_ms: nil}}
  end

  @impl true
  def handle_info(:prune, state) do
    now_ms = System.monotonic_time(:millisecond)
    prune_expired(state.read_table, now_ms)
    prune_expired(state.write_table, now_ms)
    Process.send_after(self(), :prune, @prune_interval_ms)
    {:noreply, state}
  end

  defp table_and_cap(:read, opts) do
    {
      Keyword.get(opts, :read_table, @read_table),
      Keyword.get(opts, :max_read_buckets, @max_read_buckets)
    }
  end

  defp table_and_cap(_write_scope, opts) do
    {
      Keyword.get(opts, :write_table, @write_table),
      Keyword.get(opts, :max_write_buckets, @max_write_buckets)
    }
  end

  defp maybe_prune_on_demand(table, meta_table, now_ms) do
    key = {:last_prune, table}

    should_prune? =
      case :ets.lookup(meta_table, key) do
        [{^key, last_ms}] when now_ms - last_ms < @on_demand_prune_throttle_ms -> false
        _ -> true
      end

    if should_prune? do
      :ets.insert(meta_table, {key, now_ms})
      prune_expired(table, now_ms)
    end
  end

  defp prune_expired(table, now_ms) do
    :ets.select_delete(table, [
      {{:_, :_, :"$1"}, [{:<, :"$1", now_ms}], [true]}
    ])
  end
end
