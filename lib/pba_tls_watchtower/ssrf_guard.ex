defmodule PbaTlsWatchtower.SsrfGuard do
  @moduledoc """
  Fail-closed SSRF protection, bounded DNS resolution, DNS-rebinding IP pinning,
  and trusted-proxy CIDR matching.

  Enforces strict RFC 1123 public DNS hostnames, rejects IP literals and
  internal/container suffixes, resolves both A and AAAA records with a hard
  <= 2_000 ms deadline, requires EVERY single resolved address (up to 32) to be
  globally routable public unicast, and returns a pinned IP tuple so downstream
  TCP/TLS sockets never perform a second DNS lookup.
  """

  import Bitwise

  @blocked_tlds MapSet.new([
                  "local",
                  "localhost",
                  "internal",
                  "arpa",
                  "lan",
                  "localdomain",
                  "corp",
                  "intranet",
                  "invalid",
                  "test",
                  "onion",
                  "podman",
                  "docker",
                  "svc",
                  "cluster",
                  "home",
                  "private",
                  "consul",
                  "localnet"
                ])

  @blocked_exact MapSet.new([
                   "localhost",
                   "metadata",
                   "metadata.google.internal",
                   "metadata.goog",
                   "instance-data"
                 ])

  @max_host_length 253
  @max_resolved_ips 32
  @max_dns_timeout_ms 2_000

  @type ip_tuple :: :inet.ip_address()
  @type cidr :: {ip_tuple(), non_neg_integer()}
  @type pinned_target :: %{
          target_id: String.t(),
          host: String.t(),
          port: pos_integer(),
          ip: ip_tuple(),
          ip_text: String.t(),
          family: :inet | :inet6
        }

  @doc """
  Parses and validates a target specification (`"example.com"` or `"example.com:443"`).
  By default only port 443 is permitted unless `allow_custom_ports: true`.
  """
  @spec parse_target(String.t(), keyword()) ::
          {:ok, %{host: String.t(), port: pos_integer(), target_id: String.t()}}
          | {:error, atom()}
  def parse_target(raw, opts \\ []) when is_binary(raw) do
    allow_custom_ports =
      Keyword.get(
        opts,
        :allow_custom_ports,
        Application.get_env(:pba_tls_watchtower, :allow_custom_ports, false)
      )

    cleaned = raw |> String.trim() |> String.downcase()

    cond do
      cleaned == "" ->
        {:error, :empty_host}

      String.contains?(cleaned, ["://", "/", "\\", "@", " ", "\t", "\r", "\n", "?", "#", "[", "]"]) ->
        {:error, :invalid_host_syntax}

      true ->
        case String.split(cleaned, ":") do
          [host] ->
            validate_host_and_port(host, 443, allow_custom_ports)

          [host, port_str] ->
            case Integer.parse(port_str) do
              {port, ""} when port >= 1 and port <= 65_535 ->
                validate_host_and_port(host, port, allow_custom_ports)

              _ ->
                {:error, :invalid_port}
            end

          _ ->
            {:error, :invalid_host_syntax}
        end
    end
  end

  @doc """
  Validates a public DNS hostname, resolves A and AAAA records within a hard
  `<= 2_000 ms` bound, verifies EVERY resolved IP (rejecting `> 32` records) is
  public, and pins a single verified IP tuple for socket connect.
  """
  @spec resolve_and_pin(String.t(), keyword()) :: {:ok, pinned_target()} | {:error, atom()}
  def resolve_and_pin(raw_target, opts \\ []) when is_binary(raw_target) do
    dns_timeout =
      case Keyword.get(opts, :deadline_ms) do
        deadline when is_integer(deadline) ->
          min(@max_dns_timeout_ms, deadline - System.monotonic_time(:millisecond))

        _ ->
          min(@max_dns_timeout_ms, Keyword.get(opts, :dns_timeout_ms, @max_dns_timeout_ms))
      end

    resolver =
      Keyword.get(opts, :resolver, fn host -> default_resolve(host, dns_timeout) end)

    if dns_timeout <= 0 do
      {:error, :timeout}
    else
      with {:ok, %{host: host, port: port, target_id: target_id}} <- parse_target(raw_target, opts),
           {:ok, ips} <- resolve_all(host, resolver),
           :ok <- verify_all_public(ips) do
        chosen = pick_preferred_ip(ips)
        family = if tuple_size(chosen) == 4, do: :inet, else: :inet6

        {:ok,
         %{
           target_id: target_id,
           host: host,
           port: port,
           ip: chosen,
           ip_text: format_ip(chosen),
           family: family
         }}
      end
    end
  end

  @doc """
  Validates an outbound webhook URL for dry-run alert previews.
  Requires strict HTTPS, rejects ANY userinfo (including empty `https://@host`),
  validates public DNS + public IPs.
  """
  @spec validate_webhook_url(String.t(), keyword()) :: {:ok, String.t()} | {:error, atom()}
  def validate_webhook_url(url, opts \\ []) when is_binary(url) do
    trimmed = String.trim(url)

    cond do
      trimmed == "" ->
        {:error, :empty_url}

      byte_size(trimmed) > 512 ->
        {:error, :url_too_long}

      Regex.match?(~r/[\x00-\x1F\x7F\s]/, trimmed) ->
        {:error, :invalid_url_characters}

      true ->
        uri = URI.parse(trimmed)

        cond do
          uri.scheme != "https" ->
            {:error, :https_required}

          not is_nil(uri.userinfo) or
              (is_binary(uri.authority) and String.contains?(uri.authority, "@")) ->
            {:error, :userinfo_not_allowed}

          not is_binary(uri.host) or uri.host == "" ->
            {:error, :invalid_host}

          uri.port not in [nil, 443] ->
            {:error, :port_not_allowed}

          true ->
            target = "#{uri.host}:443"

            case resolve_and_pin(target, opts) do
              {:ok, _pinned} -> {:ok, trimmed}
              {:error, reason} -> {:error, reason}
            end
        end
    end
  end

  @doc """
  Returns true strictly if the given IPv4 or IPv6 tuple is a globally routable
  public unicast address safe for outbound TLS probing.
  """
  @spec public_ip?(ip_tuple()) :: boolean()
  def public_ip?({a, b, c, d})
      when a in 0..255 and b in 0..255 and c in 0..255 and d in 0..255 do
    not (a == 0 or
           a == 10 or
           a == 127 or
           (a == 100 and b >= 64 and b <= 127) or
           (a == 169 and b == 254) or
           (a == 172 and b >= 16 and b <= 31) or
           (a == 192 and b == 0 and c == 0) or
           (a == 192 and b == 0 and c == 2) or
           (a == 192 and b == 88 and c == 99) or
           (a == 192 and b == 168) or
           (a == 198 and (b == 18 or b == 19)) or
           (a == 198 and b == 51 and c == 100) or
           (a == 203 and b == 0 and c == 113) or
           a >= 224)
  end

  def public_ip?({a, b, c, d, e, f, g, h})
      when a in 0..65_535 and b in 0..65_535 and c in 0..65_535 and d in 0..65_535 and
             e in 0..65_535 and f in 0..65_535 and g in 0..65_535 and h in 0..65_535 do
    # Strict IANA Global Unicast 2000::/3 allowlist automatically blocks:
    # ::/128, ::1/128, ::ffff:0:0/96 (IPv4-mapped), 64:ff9b::/96 (NAT64),
    # 100::/64 (discard), fc00::/7 (ULA), fe80::/10 (link-local), ff00::/8 (multicast).
    global_unicast? = band(a, 0xE000) == 0x2000

    # Also block special-purpose / IPv4-embedding / documentation ranges inside 2000::/3:
    # - 2001::/32 (Teredo)
    # - 2001:2::/48 (Benchmarking)
    # - 2001:10::/28 & 2001:20::/28 (ORCHID)
    # - 2001:db8::/32 (Documentation RFC 3849)
    # - 2002::/16 (6to4)
    # - 3fff::/20 (Documentation RFC 9637)
    special_in_global? =
      (a == 0x2001 and b == 0x0000) or
        (a == 0x2001 and b == 0x0002 and c == 0x0000) or
        (a == 0x2001 and b >= 0x0010 and b <= 0x002F) or
        (a == 0x2001 and b == 0x0DB8) or
        a == 0x2002 or
        (a == 0x3FFF and b <= 0x0FFF)

    global_unicast? and not special_in_global?
  end

  def public_ip?(_), do: false

  @doc """
  Parses an IPv4 or IPv6 CIDR string (`"127.0.0.0/8"`, `"::1/128"`, or bare IP).
  """
  @spec parse_cidr(String.t()) :: {:ok, cidr()} | :error
  def parse_cidr(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    case String.split(trimmed, "/", parts: 2) do
      [ip_str] ->
        case :inet.parse_address(String.to_charlist(ip_str)) do
          {:ok, ip} when tuple_size(ip) == 4 -> {:ok, {ip, 32}}
          {:ok, ip} when tuple_size(ip) == 8 -> {:ok, {ip, 128}}
          _ -> :error
        end

      [ip_str, prefix_str] ->
        with {:ok, ip} <- :inet.parse_address(String.to_charlist(ip_str)),
             true <- Regex.match?(~r/^[0-9]+$/, prefix_str),
             {prefix, ""} <- Integer.parse(prefix_str) do
          max_bits = if tuple_size(ip) == 4, do: 32, else: 128
          if prefix >= 0 and prefix <= max_bits, do: {:ok, {ip, prefix}}, else: :error
        else
          _ -> :error
        end
    end
  end

  def parse_cidr(_), do: :error

  @doc """
  Parses a list of CIDR strings, ignoring malformed entries safely.
  """
  @spec parse_cidrs([String.t()]) :: [cidr()]
  def parse_cidrs(list) when is_list(list) do
    Enum.flat_map(list, fn item ->
      case parse_cidr(item) do
        {:ok, cidr} -> [cidr]
        :error -> []
      end
    end)
  end

  def parse_cidrs(_), do: []

  @doc """
  Returns true if `ip` matches any CIDR in `cidrs`. Handles IPv4-mapped IPv6
  addresses consistently by normalizing them when matching IPv4 CIDRs.
  """
  @spec ip_in_cidrs?(ip_tuple(), [cidr()]) :: boolean()
  def ip_in_cidrs?(ip, cidrs) when is_tuple(ip) and is_list(cidrs) do
    normalized_ip = unwrap_v4_mapped(ip)
    Enum.any?(cidrs, &ip_in_cidr?(normalized_ip, &1))
  end

  def ip_in_cidrs?(_, _), do: false

  @doc """
  Normalizes an IP tuple into a rate-limit bucket key.
  IPv6 addresses are masked to `/64` (`{a, b, c, d, 0, 0, 0, 0}`) so an attacker
  with a `/64` allocation cannot trivially rotate interface IDs to bypass limits.
  """
  @spec normalize_rate_limit_ip(ip_tuple()) :: String.t()
  def normalize_rate_limit_ip(ip) when is_tuple(ip) do
    case unwrap_v4_mapped(ip) do
      {_, _, _, _} = v4 ->
        format_ip(v4)

      {a, b, c, d, _, _, _, _} ->
        format_ip({a, b, c, d, 0, 0, 0, 0}) <> "/64"
    end
  end

  @doc """
  Formats an IPv4 or IPv6 tuple to string.
  """
  @spec format_ip(ip_tuple()) :: String.t()
  def format_ip(ip) do
    case :inet.ntoa(ip) do
      chars when is_list(chars) -> List.to_string(chars)
      _ -> "unknown"
    end
  end

  defp unwrap_v4_mapped({0, 0, 0, 0, 0, 0xFFFF, hi, lo}) do
    {bsr(hi, 8), band(hi, 0xFF), bsr(lo, 8), band(lo, 0xFF)}
  end

  defp unwrap_v4_mapped(ip), do: ip

  defp ip_in_cidr?({_, _, _, _} = ip, {{_, _, _, _} = net, prefix}) do
    shift = 32 - prefix
    bsr(ip4_to_int(ip), shift) == bsr(ip4_to_int(net), shift)
  end

  defp ip_in_cidr?({_, _, _, _, _, _, _, _} = ip, {{_, _, _, _, _, _, _, _} = net, prefix}) do
    shift = 128 - prefix
    bsr(ip6_to_int(ip), shift) == bsr(ip6_to_int(net), shift)
  end

  defp ip_in_cidr?(_, _), do: false

  defp ip4_to_int({a, b, c, d}) do
    bsl(a, 24) + bsl(b, 16) + bsl(c, 8) + d
  end

  defp ip6_to_int({a, b, c, d, e, f, g, h}) do
    bsl(a, 112) + bsl(b, 96) + bsl(c, 80) + bsl(d, 64) +
      bsl(e, 48) + bsl(f, 32) + bsl(g, 16) + h
  end

  defp validate_host_and_port(host, port, allow_custom_ports) do
    cond do
      port != 443 and not allow_custom_ports ->
        {:error, :port_not_allowed}

      not valid_public_hostname?(host) ->
        {:error, :invalid_or_blocked_host}

      true ->
        {:ok, %{host: host, port: port, target_id: "#{host}:#{port}"}}
    end
  end

  defp valid_public_hostname?(host) do
    cond do
      byte_size(host) == 0 or byte_size(host) > @max_host_length ->
        false

      MapSet.member?(@blocked_exact, host) ->
        false

      String.starts_with?(host, ".") or String.ends_with?(host, ".") ->
        false

      match?({:ok, _}, :inet.parse_address(String.to_charlist(host))) ->
        false

      true ->
        labels = String.split(host, ".")

        length(labels) >= 2 and
          Enum.all?(labels, &valid_dns_label?/1) and
          valid_public_tld?(List.last(labels))
    end
  end

  defp valid_dns_label?(label) do
    len = byte_size(label)

    len >= 1 and len <= 63 and
      Regex.match?(~r/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/, label)
  end

  defp valid_public_tld?(tld) do
    not MapSet.member?(@blocked_tlds, tld) and
      (Regex.match?(~r/^[a-z]{2,63}$/, tld) or Regex.match?(~r/^xn--[a-z0-9]{1,59}$/, tld))
  end

  defp resolve_all(host, resolver) do
    case resolver.(host) do
      {:ok, ips} when is_list(ips) and ips != [] ->
        unique_ips = Enum.uniq(ips)

        if length(unique_ips) > @max_resolved_ips do
          {:error, :too_many_dns_records}
        else
          {:ok, unique_ips}
        end

      {:ok, []} ->
        {:error, :dns_no_records}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp default_resolve(host, timeout_ms) do
    charlist = String.to_charlist(host)
    bounded = max(100, min(timeout_ms, @max_dns_timeout_ms))

    t4 = Task.async(fn -> :inet.getaddrs(charlist, :inet) end)
    t6 = Task.async(fn -> :inet.getaddrs(charlist, :inet6) end)

    results = Task.yield_many([t4, t6], bounded)

    {ips, timed_out_count} =
      Enum.reduce(results, {[], 0}, fn {task, res}, {acc, to_cnt} ->
        case res do
          {:ok, {:ok, list}} ->
            {acc ++ list, to_cnt}

          {:ok, _err} ->
            {acc, to_cnt}

          nil ->
            _ = Task.shutdown(task, :brutal_kill)
            {acc, to_cnt + 1}

          {:exit, _} ->
            {acc, to_cnt}
        end
      end)

    case Enum.uniq(ips) do
      [] when timed_out_count > 0 -> {:error, :timeout}
      [] -> {:error, :dns_resolution_failed}
      list -> {:ok, list}
    end
  end

  defp verify_all_public(ips) do
    if Enum.all?(ips, &public_ip?/1) do
      :ok
    else
      {:error, :ssrf_blocked_ip}
    end
  end

  defp pick_preferred_ip(ips) do
    Enum.find(ips, fn ip -> tuple_size(ip) == 4 end) || hd(ips)
  end
end
