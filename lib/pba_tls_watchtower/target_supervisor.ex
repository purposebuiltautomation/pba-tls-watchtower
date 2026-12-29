defmodule PbaTlsWatchtower.TargetSupervisor do
  @moduledoc """
  DynamicSupervisor spawning one isolated `TargetWorker` per monitored domain
  using `:one_for_one` fault isolation and bounded target cardinality (`<= 64`).
  """

  use DynamicSupervisor

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.SsrfGuard
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetWorker

  @default_registry PbaTlsWatchtower.WatchRegistry

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    DynamicSupervisor.start_link(__MODULE__, opts, name: name)
  end

  @impl true
  def init(opts) do
    max_restarts = Keyword.get(opts, :max_restarts, 30)
    max_seconds = Keyword.get(opts, :max_seconds, 30)

    DynamicSupervisor.init(
      strategy: :one_for_one,
      max_restarts: max_restarts,
      max_seconds: max_seconds
    )
  end

  @doc """
  Starts a supervised `TargetWorker` for a validated public target or the safe
  built-in synthetic demo target. Enforces `<= max_targets` cardinality.
  """
  @spec start_target(String.t(), keyword()) :: {:ok, pid()} | {:error, term()}
  def start_target(raw_target, opts \\ []) when is_binary(raw_target) do
    supervisor = Keyword.get(opts, :supervisor, __MODULE__)
    registry = Keyword.get(opts, :registry, @default_registry)
    cap = Keyword.get(opts, :max_targets, StateTable.max_targets())

    with {:ok, canonical_id} <- validate_target_id(raw_target, opts),
         :ok <- check_capacity(supervisor, registry, canonical_id, cap) do
      worker_opts =
        opts
        |> Keyword.put(:target_id, canonical_id)
        |> Keyword.put(:registry, registry)

      case DynamicSupervisor.start_child(supervisor, {TargetWorker, worker_opts}) do
        {:ok, pid} -> {:ok, pid}
        {:error, {:already_started, pid}} -> {:ok, pid}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  @doc """
  Returns a sorted list of `%{target_id: id, pid: inspect(pid), alive: bool}`
  for all workers registered in `WatchRegistry`.
  """
  @spec list_workers(atom()) :: [%{target_id: String.t(), pid: String.t(), raw_pid: pid()}]
  def list_workers(registry \\ @default_registry) do
    Registry.select(registry, [{{:"$1", :"$2", :_}, [], [{{:"$1", :"$2"}}]}])
    |> Enum.map(fn {target_id, pid} ->
      %{target_id: target_id, pid: inspect(pid), raw_pid: pid}
    end)
    |> Enum.sort_by(& &1.target_id)
  end

  @spec worker_count(atom()) :: non_neg_integer()
  def worker_count(supervisor \\ __MODULE__) do
    %{active: active} = DynamicSupervisor.count_children(supervisor)
    active
  end

  defp validate_target_id(raw_target, opts) do
    if raw_target == PbaTlsWatchtower.synthetic_target_id() or Keyword.get(opts, :skip_validation, false) do
      {:ok, raw_target}
    else
      case SsrfGuard.parse_target(raw_target, opts) do
        {:ok, %{target_id: id}} -> {:ok, id}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  defp check_capacity(supervisor, registry, target_id, cap) do
    case Registry.lookup(registry, target_id) do
      [{_pid, _}] ->
        :ok

      [] ->
        %{active: active} = DynamicSupervisor.count_children(supervisor)
        if active < cap, do: :ok, else: {:error, :max_targets_reached}
    end
  end
end
