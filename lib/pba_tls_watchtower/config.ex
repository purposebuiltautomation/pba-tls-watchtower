defmodule PbaTlsWatchtower.Config do
  @moduledoc """
  Runtime environment configuration loader invoked inside `Application.start/2`.

  Loading environment variables directly in Erlang eliminates the second BEAM
  boot pass required by `runtime.exs` and avoids writing temporary `sys.config`
  files, enabling pure `--read-only` root filesystems without writable `/tmp`.
  """

  @base_path_regex ~r/^\/[a-zA-Z0-9\/_-]+$/
  @umami_url_regex ~r/^https:\/\/[a-zA-Z0-9.-]+\/[a-zA-Z0-9._\/-]+$/
  @umami_id_regex ~r/^[0-9a-fA-F-]{8,64}$/

  @spec apply_env!() :: :ok
  def apply_env! do
    if Application.get_env(:pba_tls_watchtower, :load_env, true) do
      put_if_env(:bind_host, "PBA_BIND_HOST", &String.trim/1)
      put_int_if_env(:port, "PBA_PORT", 1, 65_535)
      put_if_env(:base_path, "PBA_BASE_PATH", &normalize_base_path/1)
      put_bool_if_env(:trust_proxy, "PBA_TRUST_PROXY")
      put_bool_if_env(:trust_cf_connecting_ip, "PBA_TRUST_CF_CONNECTING_IP")
      put_bool_if_env(:demo_fault_probe, "PBA_DEMO_FAULT_PROBE")
      put_bool_if_env(:allow_custom_ports, "PBA_ALLOW_CUSTOM_PORTS")
      put_int_if_env(:poll_interval_ms, "PBA_POLL_INTERVAL_MS", 15_000, 86_400_000)
      put_int_if_env(:poll_jitter_ms, "PBA_POLL_JITTER_MS", 1_000, 300_000)
      put_int_if_env(:probe_timeout_ms, "PBA_PROBE_TIMEOUT_MS", 1_000, 5_000)
      put_int_if_env(:fault_cooldown_ms, "PBA_FAULT_COOLDOWN_MS", 1_000, 60_000)
      put_int_if_env(:max_outbound_probes, "PBA_MAX_OUTBOUND_PROBES", 1, 32)
      put_if_env(:umami_script_url, "PBA_UMAMI_SCRIPT_URL", &sanitize_umami_url/1)
      put_if_env(:umami_website_id, "PBA_UMAMI_WEBSITE_ID", &sanitize_umami_id/1)

      put_csv_if_env(:trusted_proxy_cidrs, "PBA_TRUSTED_PROXY_CIDRS", 32)
      put_csv_if_env(:allowed_origins, "PBA_ALLOWED_ORIGINS", 32)
      put_csv_if_env(:default_targets, "PBA_TARGETS", 64)
    end

    :ok
  end

  @doc """
  Validates and normalizes `PBA_BASE_PATH` against `~r/^\\/[a-zA-Z0-9\\/_-]+$/`.
  Invalid paths or traversal attempts safely fall back to `""`.
  """
  @spec normalize_base_path(String.t()) :: String.t()
  def normalize_base_path(raw) when is_binary(raw) do
    trimmed = raw |> String.trim() |> String.trim_trailing("/")

    candidate =
      cond do
        trimmed == "" or trimmed == "/" -> ""
        String.starts_with?(trimmed, "/") -> trimmed
        true -> "/" <> trimmed
      end

    cond do
      candidate == "" ->
        ""

      String.contains?(candidate, ["..", "//"]) ->
        ""

      Regex.match?(@base_path_regex, candidate) and byte_size(candidate) <= 128 ->
        candidate

      true ->
        ""
    end
  end

  def normalize_base_path(_), do: ""

  @spec sanitize_umami_url(String.t()) :: String.t()
  def sanitize_umami_url(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    if trimmed != "" and byte_size(trimmed) <= 256 and Regex.match?(@umami_url_regex, trimmed) do
      trimmed
    else
      ""
    end
  end

  def sanitize_umami_url(_), do: ""

  @spec sanitize_umami_id(String.t()) :: String.t()
  def sanitize_umami_id(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    if trimmed != "" and Regex.match?(@umami_id_regex, trimmed) do
      trimmed
    else
      ""
    end
  end

  def sanitize_umami_id(_), do: ""

  defp put_if_env(key, env_var, transform) do
    case System.get_env(env_var) do
      nil -> :ok
      raw -> Application.put_env(:pba_tls_watchtower, key, transform.(raw))
    end
  end

  defp put_bool_if_env(key, env_var) do
    case System.get_env(env_var) do
      nil ->
        :ok

      raw ->
        val = String.downcase(String.trim(raw)) in ["1", "true", "yes", "on"]
        Application.put_env(:pba_tls_watchtower, key, val)
    end
  end

  defp put_int_if_env(key, env_var, min_val, max_val) do
    case System.get_env(env_var) do
      nil ->
        :ok

      raw ->
        case Integer.parse(String.trim(raw)) do
          {n, ""} when n >= min_val and n <= max_val ->
            Application.put_env(:pba_tls_watchtower, key, n)

          _ ->
            :ok
        end
    end
  end

  defp put_csv_if_env(key, env_var, max_items) do
    case System.get_env(env_var) do
      nil ->
        :ok

      raw ->
        items =
          raw
          |> String.split(",", trim: true)
          |> Enum.map(&String.trim/1)
          |> Enum.reject(&(&1 == ""))
          |> Enum.take(max_items)

        if items != [] do
          Application.put_env(:pba_tls_watchtower, key, items)
        end
    end
  end
end
