defmodule PbaTlsWatchtower.HttpServer do
  @moduledoc """
  Zero-dependency pure Erlang `:gen_tcp` HTTP/1.1 server supervised under OTP.

  Enforces bounded connection concurrency (`Task.Supervisor` `max_children: 64`),
  shared monotonic slowloris request deadlines (`<= 5s`), iodata chunk
  accumulation, strict HTTP/1.1 parsing (`HttpParser`), trusted-proxy CIDR
  client IP extraction with IPv6 `/64` normalization, isolated read/write rate
  limiting, outbound probe concurrency cap (`<= 8`), per-request CSP nonces,
  and closed public error responses.
  """

  use GenServer

  require Logger

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.AlertFormatter
  alias PbaTlsWatchtower.CbomExporter
  alias PbaTlsWatchtower.FaultProbe
  alias PbaTlsWatchtower.HttpParser
  alias PbaTlsWatchtower.RateLimiter
  alias PbaTlsWatchtower.SsrfGuard
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetSupervisor
  alias PbaTlsWatchtower.TlsInspector
  alias PbaTlsWatchtower.WebUi

  @recv_timeout_ms 5_000
  @send_timeout_ms 5_000
  @busy_send_timeout_ms 250
  @inspect_limit_per_min 10
  @fault_limit_per_min 6
  @alert_limit_per_min 30
  @read_limit_per_min 120

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  @spec bound_port(GenServer.server()) :: {:ok, non_neg_integer()} | {:error, term()}
  def bound_port(server \\ __MODULE__) do
    GenServer.call(server, :bound_port)
  end

  @doc """
  Resolves the normalized client rate-limit IP key from the raw TCP peer IP
  tuple and HTTP headers. Forwarded headers are honored ONLY when
  `trust_proxy == true` AND `peer_ip` belongs to `trusted_proxy_cidrs`.
  Invalid header values fall back to `peer_ip`. IPv6 addresses are normalized
  to `/64`.
  """
  @spec resolve_client_ip(
          SsrfGuard.ip_tuple(),
          map(),
          boolean(),
          [SsrfGuard.cidr()],
          boolean()
        ) :: String.t()
  def resolve_client_ip(peer_ip, headers, trust_proxy, trusted_proxy_cidrs, trust_cf_ip)
      when is_tuple(peer_ip) and is_map(headers) do
    chosen_ip =
      if trust_proxy and SsrfGuard.ip_in_cidrs?(peer_ip, trusted_proxy_cidrs) do
        extract_forwarded_ip(headers, trust_cf_ip) || peer_ip
      else
        peer_ip
      end

    SsrfGuard.normalize_rate_limit_ip(chosen_ip)
  end

  def resolve_client_ip(_other, _headers, _trust_proxy, _cidrs, _cf), do: "unknown"

  @impl true
  def init(opts) do
    bind_host =
      Keyword.get(opts, :bind_host, Application.get_env(:pba_tls_watchtower, :bind_host, "127.0.0.1"))

    port = Keyword.get(opts, :port, Application.get_env(:pba_tls_watchtower, :port, 8080))

    base_path =
      Keyword.get(opts, :base_path, Application.get_env(:pba_tls_watchtower, :base_path, ""))
      |> PbaTlsWatchtower.Config.normalize_base_path()

    trust_proxy =
      Keyword.get(opts, :trust_proxy, Application.get_env(:pba_tls_watchtower, :trust_proxy, false))

    trusted_proxy_cidrs =
      Keyword.get(
        opts,
        :trusted_proxy_cidrs,
        Application.get_env(:pba_tls_watchtower, :trusted_proxy_cidrs, ["127.0.0.0/8", "::1/128"])
      )
      |> SsrfGuard.parse_cidrs()

    trust_cf_ip =
      Keyword.get(
        opts,
        :trust_cf_connecting_ip,
        Application.get_env(:pba_tls_watchtower, :trust_cf_connecting_ip, false)
      )

    demo_fault_probe =
      Keyword.get(
        opts,
        :demo_fault_probe,
        Application.get_env(:pba_tls_watchtower, :demo_fault_probe, true)
      )

    allowed_origins =
      Keyword.get(
        opts,
        :allowed_origins,
        Application.get_env(:pba_tls_watchtower, :allowed_origins, [])
      )

    umami_script_url =
      Keyword.get(
        opts,
        :umami_script_url,
        Application.get_env(:pba_tls_watchtower, :umami_script_url, "")
      )
      |> PbaTlsWatchtower.Config.sanitize_umami_url()

    umami_website_id =
      Keyword.get(
        opts,
        :umami_website_id,
        Application.get_env(:pba_tls_watchtower, :umami_website_id, "")
      )
      |> PbaTlsWatchtower.Config.sanitize_umami_id()

    task_sup = Keyword.get(opts, :task_supervisor, PbaTlsWatchtower.HttpTaskSupervisor)
    inspect_limit = Keyword.get(opts, :inspect_limit_per_min, @inspect_limit_per_min)

    fault_cooldown_ms =
      Keyword.get(
        opts,
        :fault_cooldown_ms,
        Application.get_env(:pba_tls_watchtower, :fault_cooldown_ms, 3_000)
      )

    max_outbound_probes =
      Keyword.get(
        opts,
        :max_outbound_probes,
        Application.get_env(:pba_tls_watchtower, :max_outbound_probes, 8)
      )

    recv_timeout_ms = Keyword.get(opts, :recv_timeout_ms, @recv_timeout_ms)
    inspector = Keyword.get(opts, :inspector, &TlsInspector.inspect_target/2)

    ip_tuple = parse_bind_ip(bind_host)

    listen_opts = [
      :binary,
      packet: :raw,
      active: false,
      reuseaddr: true,
      ip: ip_tuple,
      backlog: 128,
      send_timeout: @send_timeout_ms,
      send_timeout_close: true
    ]

    case :gen_tcp.listen(port, listen_opts) do
      {:ok, listen_sock} ->
        {:ok, actual_port} = :inet.port(listen_sock)

        cfg = %{
          base_path: base_path,
          trust_proxy: trust_proxy,
          trusted_proxy_cidrs: trusted_proxy_cidrs,
          trust_cf_ip: trust_cf_ip,
          demo_fault_probe: demo_fault_probe,
          allowed_origins: allowed_origins,
          umami_script_url: umami_script_url,
          umami_website_id: umami_website_id,
          inspect_limit: inspect_limit,
          fault_cooldown_ms: fault_cooldown_ms,
          max_outbound_probes: max_outbound_probes,
          recv_timeout_ms: recv_timeout_ms,
          inspector: inspector,
          started_mono_s: System.monotonic_time(:second)
        }

        acceptor = spawn_link(fn -> accept_loop(listen_sock, task_sup, cfg) end)

        Logger.info(
          "PbaTlsWatchtower HTTP server listening on #{bind_host}:#{actual_port} (base_path=#{inspect(base_path)})"
        )

        {:ok, %{listen_sock: listen_sock, port: actual_port, acceptor: acceptor, cfg: cfg}}

      {:error, reason} ->
        {:stop, reason}
    end
  end

  @impl true
  def handle_call(:bound_port, _from, state) do
    {:reply, {:ok, state.port}, state}
  end

  @impl true
  def terminate(_reason, %{listen_sock: sock}) do
    :gen_tcp.close(sock)
    :ok
  end

  def terminate(_reason, _state), do: :ok

  defp accept_loop(listen_sock, task_sup, cfg) do
    case :gen_tcp.accept(listen_sock) do
      {:ok, client_sock} ->
        case Task.Supervisor.start_child(task_sup, fn -> handle_client(client_sock, cfg) end) do
          {:ok, pid} ->
            case :gen_tcp.controlling_process(client_sock, pid) do
              :ok ->
                send(pid, :socket_ready)

              {:error, _reason} ->
                :gen_tcp.close(client_sock)
            end

          {:error, :max_children} ->
            _ = :inet.setopts(client_sock, send_timeout: @busy_send_timeout_ms, send_timeout_close: true)
            _ = send_json(client_sock, 503, %{error: "server_busy"}, [{"Retry-After", "2"}])
            :gen_tcp.close(client_sock)

          {:error, _reason} ->
            :gen_tcp.close(client_sock)
        end

        accept_loop(listen_sock, task_sup, cfg)

      {:error, :closed} ->
        :ok

      {:error, _reason} ->
        Process.sleep(10)
        accept_loop(listen_sock, task_sup, cfg)
    end
  end

  defp handle_client(sock, cfg) do
    receive do
      :socket_ready -> :ok
    after
      1_000 -> :ok
    end

    try do
      peer_ip = peer_ip_tuple(sock)

      case read_http_request(sock, cfg.recv_timeout_ms) do
        {:ok, req} ->
          effective_ip =
            resolve_client_ip(
              peer_ip,
              req.headers,
              cfg.trust_proxy,
              cfg.trusted_proxy_cidrs,
              cfg.trust_cf_ip
            )

          dispatch(sock, req, effective_ip, cfg)

        {:error, status, code} ->
          send_json(sock, status, %{error: code})
      end
    rescue
      _ ->
        send_json(sock, 500, %{error: "internal_error"})
    after
      :gen_tcp.close(sock)
    end
  end

  defp read_http_request(sock, recv_timeout_ms) do
    max_head = HttpParser.max_header_bytes()
    deadline = System.monotonic_time(:millisecond) + recv_timeout_ms

    with {:ok, head_bin, leftover} <- recv_until_header_end(sock, [], <<>>, 0, max_head, deadline),
         {:ok, req_head, content_length} <- HttpParser.parse_head(head_bin),
         {:ok, body} <- recv_body(sock, leftover, content_length, deadline) do
      {:ok, Map.put(req_head, :body, body)}
    end
  end

  # O(N) iodata header accumulation with shared monotonic slowloris deadline.
  defp recv_until_header_end(sock, chunks_rev, tail, total_bytes, max_bytes, deadline) do
    rem_ms = deadline - System.monotonic_time(:millisecond)

    if rem_ms <= 0 do
      {:error, 408, "request_timeout"}
    else
      case :gen_tcp.recv(sock, 0, rem_ms) do
        {:ok, chunk} ->
          scan_buf = tail <> chunk

          case :binary.match(scan_buf, "\r\n\r\n") do
            {pos, 4} ->
              prefix_len = total_bytes - byte_size(tail)
              head_len = prefix_len + pos

              if head_len > max_bytes do
                {:error, 431, "request_header_fields_too_large"}
              else
                full = [chunk | chunks_rev] |> Enum.reverse() |> IO.iodata_to_binary()
                <<head::binary-size(head_len), "\r\n\r\n", rest::binary>> = full
                {:ok, head, rest}
              end

            :nomatch ->
              new_total = total_bytes + byte_size(chunk)

              if new_total > max_bytes + 4 do
                {:error, 431, "request_header_fields_too_large"}
              else
                tail_len = min(3, byte_size(scan_buf))
                new_tail = binary_part(scan_buf, byte_size(scan_buf) - tail_len, tail_len)
                recv_until_header_end(sock, [chunk | chunks_rev], new_tail, new_total, max_bytes, deadline)
              end
          end

        {:error, :timeout} ->
          {:error, 408, "request_timeout"}

        {:error, _} ->
          {:error, 400, "connection_closed"}
      end
    end
  end

  defp recv_body(_sock, _leftover, 0, _deadline), do: {:ok, <<>>}

  defp recv_body(sock, leftover, needed, deadline) when needed <= 32_768 do
    if byte_size(leftover) >= needed do
      <<body::binary-size(needed), _::binary>> = leftover
      {:ok, body}
    else
      recv_body_loop(sock, [leftover], byte_size(leftover), needed, deadline)
    end
  end

  defp recv_body(_sock, _leftover, _needed, _deadline), do: {:error, 413, "payload_too_large"}

  defp recv_body_loop(_sock, chunks_rev, received, needed, _deadline) when received >= needed do
    full = chunks_rev |> Enum.reverse() |> IO.iodata_to_binary()
    <<body::binary-size(needed), _::binary>> = full
    {:ok, body}
  end

  defp recv_body_loop(sock, chunks_rev, received, needed, deadline) do
    rem_ms = deadline - System.monotonic_time(:millisecond)

    if rem_ms <= 0 do
      {:error, 408, "request_timeout"}
    else
      remaining = needed - received

      case :gen_tcp.recv(sock, remaining, rem_ms) do
        {:ok, chunk} ->
          recv_body_loop(sock, [chunk | chunks_rev], received + byte_size(chunk), needed, deadline)

        {:error, :timeout} ->
          {:error, 408, "request_timeout"}

        {:error, _} ->
          {:error, 400, "incomplete_body"}
      end
    end
  end

  defp dispatch(sock, req, client_ip, cfg) do
    {:ok, route_path} = HttpParser.strip_base_path(req.path, cfg.base_path)

    case {req.method, route_path} do
      {m, p} when m in ["GET", "HEAD"] and p in ["/", ""] ->
        nonce = :crypto.strong_rand_bytes(16) |> Base.encode64()

        html =
          WebUi.render_html(cfg.base_path, nonce, cfg.demo_fault_probe,
            umami_script_url: cfg.umami_script_url,
            umami_website_id: cfg.umami_website_id
          )

        send_html(sock, 200, html, nonce, cfg, m == "HEAD")

      {m, "/healthz"} when m in ["GET", "HEAD"] ->
        payload = %{
          status: "ok",
          app: "pba_tls_watchtower",
          version: PbaTlsWatchtower.version(),
          worker_count: TargetSupervisor.worker_count(),
          ets_targets: StateTable.count(),
          otp_release: List.to_string(:erlang.system_info(:otp_release)),
          uptime_s: max(0, System.monotonic_time(:second) - cfg.started_mono_s)
        }

        send_json(sock, 200, payload, [], m == "HEAD")

      {m, "/api/targets"} when m in ["GET", "HEAD"] ->
        with :ok <- RateLimiter.check(:read, client_ip, @read_limit_per_min, 60_000) do
          targets = StateTable.list_all()
          mem_bytes = :erlang.memory(:total)

          payload = %{
            app: "pba_tls_watchtower",
            version: PbaTlsWatchtower.version(),
            beam: %{
              otp_release: List.to_string(:erlang.system_info(:otp_release)),
              worker_count: TargetSupervisor.worker_count(),
              ets_targets: length(targets),
              process_count: :erlang.system_info(:process_count),
              memory_mb: Float.round(mem_bytes / 1_048_576.0, 2),
              uptime_s: max(0, System.monotonic_time(:second) - cfg.started_mono_s)
            },
            targets: targets
          }

          send_json(sock, 200, payload, [], m == "HEAD")
        else
          {:error, :rate_limited} -> send_json(sock, 429, %{error: "rate_limited"})
        end

      {m, "/api/cbom"} when m in ["GET", "HEAD"] ->
        with :ok <- RateLimiter.check(:read, client_ip, @read_limit_per_min, 60_000) do
          cbom = CbomExporter.build_cbom(StateTable.list_all())

          extra_headers =
            if Map.get(req.query, "download") == "1" do
              [
                {"Content-Type", "application/vnd.cyclonedx+json; charset=utf-8"},
                {"Content-Disposition", ~s(attachment; filename="pba-tls-watchtower.cbom.json")}
              ]
            else
              [{"Content-Type", "application/vnd.cyclonedx+json; charset=utf-8"}]
            end

          send_json(sock, 200, cbom, extra_headers, m == "HEAD")
        else
          {:error, :rate_limited} -> send_json(sock, 429, %{error: "rate_limited"})
        end

      {"POST", "/api/inspect"} ->
        with :ok <- HttpParser.validate_post_security(req, cfg.allowed_origins),
             :ok <- RateLimiter.check(:inspect, client_ip, cfg.inspect_limit, 60_000),
             {:ok, body_map} <- decode_json_object(req.body),
             {:ok, host} <- fetch_non_empty_string(body_map, "host"),
             :ok <- RateLimiter.acquire_outbound_slot(cfg.max_outbound_probes) do
          try do
            case cfg.inspector.(host, allow_custom_ports: false) do
              {:ok, observation} ->
                cbom = CbomExporter.build_cbom([observation], name: observation.target_id)
                send_json(sock, 200, %{observation: observation, cbom: cbom})

              {:error, reason}
              when reason in [
                     :empty_host,
                     :invalid_host_syntax,
                     :invalid_port,
                     :port_not_allowed,
                     :invalid_or_blocked_host,
                     :ssrf_blocked_ip
                   ] ->
                send_json(sock, 422, %{error: Atom.to_string(reason)})

              {:error, reason} ->
                send_json(sock, 502, %{error: public_probe_error(reason)})
            end
          after
            RateLimiter.release_outbound_slot()
          end
        else
          {:error, :rate_limited} ->
            send_json(sock, 429, %{error: "rate_limited"})

          {:error, :outbound_saturated} ->
            send_json(sock, 503, %{error: "probe_capacity_busy"}, [{"Retry-After", "2"}])

          {:error, status, code} ->
            send_json(sock, status, %{error: code})
        end

      {"POST", "/api/fault-test"} ->
        with :ok <- HttpParser.validate_post_security(req, cfg.allowed_origins),
             :ok <- RateLimiter.check(:fault_test, client_ip, @fault_limit_per_min, 60_000),
             :ok <- check_fault_enabled(cfg.demo_fault_probe),
             {:ok, body_map} <- decode_optional_json_object(req.body),
             {:ok, target_id} <- validate_synthetic_fault_target(body_map),
             :ok <- RateLimiter.acquire_fault_lock(cfg.fault_cooldown_ms) do
          try do
            case FaultProbe.run(target_id, demo_fault_probe: cfg.demo_fault_probe) do
              {:ok, proof} ->
                send_json(sock, 200, proof)

              {:error, :only_synthetic_target_allowed} ->
                send_json(sock, 403, %{error: "only_synthetic_target_allowed"})

              {:error, :fault_probe_disabled} ->
                send_json(sock, 403, %{error: "fault_probe_disabled"})

              {:error, reason} ->
                send_json(sock, 409, %{error: Atom.to_string(reason)})
            end
          after
            RateLimiter.release_fault_lock()
          end
        else
          {:error, :rate_limited} -> send_json(sock, 429, %{error: "rate_limited"})
          {:error, :cooldown_active} -> send_json(sock, 429, %{error: "fault_probe_cooldown_active"})
          {:error, status, code} -> send_json(sock, status, %{error: code})
        end

      {"POST", "/api/alert-preview"} ->
        with :ok <- HttpParser.validate_post_security(req, cfg.allowed_origins),
             :ok <- RateLimiter.check(:alert_preview, client_ip, @alert_limit_per_min, 60_000),
             {:ok, body_map} <- decode_json_object(req.body),
             {:ok, target_id} <- fetch_non_empty_string(body_map, "target_id"),
             {:ok, format} <- fetch_non_empty_string(body_map, "format"),
             {:ok, obs} <- lookup_observation(target_id) do
          webhook_url = Map.get(body_map, "webhook_url")
          run_alert_preview(sock, obs, format, webhook_url, cfg.max_outbound_probes)
        else
          {:error, :rate_limited} -> send_json(sock, 429, %{error: "rate_limited"})
          {:error, status, code} -> send_json(sock, status, %{error: code})
        end

      _ ->
        send_json(sock, 404, %{error: "not_found"})
    end
  end

  defp run_alert_preview(sock, obs, format, webhook_url, max_outbound_probes)
       when is_binary(webhook_url) and webhook_url != "" do
    case RateLimiter.acquire_outbound_slot(max_outbound_probes) do
      :ok ->
        try do
          reply_alert_preview(sock, obs, format, webhook_url)
        after
          RateLimiter.release_outbound_slot()
        end

      {:error, :outbound_saturated} ->
        send_json(sock, 503, %{error: "probe_capacity_busy"}, [{"Retry-After", "2"}])
    end
  end

  defp run_alert_preview(sock, obs, format, webhook_url, _max_outbound_probes) do
    reply_alert_preview(sock, obs, format, webhook_url)
  end

  defp reply_alert_preview(sock, obs, format, webhook_url) do
    case AlertFormatter.format_preview(obs, format, webhook_url) do
      {:ok, preview} ->
        send_json(sock, 200, preview)

      {:error, reason} ->
        send_json(sock, 422, %{error: Atom.to_string(reason)})
    end
  end

  defp check_fault_enabled(true), do: :ok
  defp check_fault_enabled(false), do: {:error, 403, "fault_probe_disabled"}

  defp validate_synthetic_fault_target(body_map) do
    target_id = Map.get(body_map, "target_id") || PbaTlsWatchtower.synthetic_target_id()

    if target_id == PbaTlsWatchtower.synthetic_target_id() do
      {:ok, target_id}
    else
      {:error, 403, "only_synthetic_target_allowed"}
    end
  end

  defp public_probe_error(:timeout), do: "probe_timeout"
  defp public_probe_error(:econnrefused), do: "connection_refused"
  defp public_probe_error(:ehostunreach), do: "host_unreachable"
  defp public_probe_error(:enetunreach), do: "network_unreachable"
  defp public_probe_error(:dns_resolution_failed), do: "dns_lookup_failed"
  defp public_probe_error(:dns_no_records), do: "dns_lookup_failed"
  defp public_probe_error(:too_many_dns_records), do: "dns_lookup_failed"
  defp public_probe_error(:cert_too_large), do: "certificate_too_large"
  defp public_probe_error(:cert_decode_failed), do: "certificate_decode_failed"
  defp public_probe_error(_), do: "tls_probe_failed"

  defp lookup_observation(target_id) do
    case StateTable.get(target_id) do
      {:ok, obs} -> {:ok, obs}
      :error -> {:error, 404, "target_not_found"}
    end
  end

  defp decode_optional_json_object(<<>>), do: {:ok, %{}}
  defp decode_optional_json_object(body), do: decode_json_object(body)

  defp decode_json_object(body) when is_binary(body) do
    case JSON.decode(body) do
      {:ok, map} when is_map(map) -> {:ok, map}
      _ -> {:error, 400, "invalid_json_object"}
    end
  end

  defp fetch_non_empty_string(map, key) do
    case Map.get(map, key) do
      val when is_binary(val) ->
        trimmed = String.trim(val)
        if trimmed != "", do: {:ok, trimmed}, else: {:error, 400, "missing_#{key}"}

      _ ->
        {:error, 400, "missing_#{key}"}
    end
  end

  defp send_html(sock, status, html, nonce, cfg, head_only?) do
    umami_origin = extract_umami_origin(cfg.umami_script_url, cfg.umami_website_id)

    {script_src, connect_src} =
      if umami_origin != "" do
        {"'nonce-#{nonce}' #{umami_origin}", "'self' #{umami_origin}"}
      else
        {"'nonce-#{nonce}'", "'self'"}
      end

    csp =
      "default-src 'none'; style-src 'unsafe-inline'; " <>
        "script-src #{script_src}; " <>
        "connect-src #{connect_src}; " <>
        "img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

    headers =
      security_headers(csp, "no-cache") ++
        [{"Content-Type", "text/html; charset=utf-8"}]

    write_response(sock, status, headers, html, head_only?)
  end

  defp extract_umami_origin("", _id), do: ""
  defp extract_umami_origin(_url, ""), do: ""

  defp extract_umami_origin(url, _id) do
    case URI.parse(url) do
      %URI{scheme: "https", host: host} when is_binary(host) and host != "" ->
        "https://#{host}"

      _ ->
        ""
    end
  end

  defp send_json(sock, status, payload, extra_headers \\ [], head_only? \\ false) do
    body = JSON.encode!(payload)
    csp = "default-src 'none'; frame-ancestors 'none'"

    has_ct? =
      Enum.any?(extra_headers, fn {k, _} -> String.downcase(k) == "content-type" end)

    ct_header = if has_ct?, do: [], else: [{"Content-Type", "application/json; charset=utf-8"}]
    headers = security_headers(csp, "no-store") ++ ct_header ++ extra_headers
    write_response(sock, status, headers, body, head_only?)
  end

  defp security_headers(csp, cache_control) do
    [
      {"Content-Security-Policy", csp},
      {"X-Content-Type-Options", "nosniff"},
      {"X-Frame-Options", "DENY"},
      {"Referrer-Policy", "no-referrer"},
      {"Permissions-Policy", "camera=(), microphone=(), geolocation=()"},
      {"Cache-Control", cache_control},
      {"Connection", "close"}
    ]
  end

  defp write_response(sock, status, headers, body, head_only?) do
    body_bin = IO.iodata_to_binary(body)
    reason = status_text(status)

    header_lines =
      [{"Content-Length", Integer.to_string(byte_size(body_bin))} | headers]
      |> Enum.map(fn {k, v} -> "#{k}: #{v}\r\n" end)

    head = ["HTTP/1.1 #{status} #{reason}\r\n", header_lines, "\r\n"]
    payload = if head_only?, do: head, else: [head, body_bin]
    :gen_tcp.send(sock, payload)
  end

  defp status_text(200), do: "OK"
  defp status_text(400), do: "Bad Request"
  defp status_text(403), do: "Forbidden"
  defp status_text(404), do: "Not Found"
  defp status_text(405), do: "Method Not Allowed"
  defp status_text(408), do: "Request Timeout"
  defp status_text(409), do: "Conflict"
  defp status_text(413), do: "Payload Too Large"
  defp status_text(414), do: "URI Too Long"
  defp status_text(415), do: "Unsupported Media Type"
  defp status_text(422), do: "Unprocessable Entity"
  defp status_text(429), do: "Too Many Requests"
  defp status_text(431), do: "Request Header Fields Too Large"
  defp status_text(500), do: "Internal Server Error"
  defp status_text(502), do: "Bad Gateway"
  defp status_text(503), do: "Service Unavailable"
  defp status_text(_), do: "Error"

  defp parse_bind_ip(host) when is_binary(host) do
    case :inet.parse_address(String.to_charlist(host)) do
      {:ok, tuple} -> tuple
      _ -> {127, 0, 0, 1}
    end
  end

  defp peer_ip_tuple(sock) do
    case :inet.peername(sock) do
      {:ok, {ip, _port}} when is_tuple(ip) -> ip
      _ -> {127, 0, 0, 1}
    end
  end

  defp extract_forwarded_ip(headers, trust_cf_ip) do
    cf_candidate = if trust_cf_ip, do: Map.get(headers, "cf-connecting-ip"), else: nil

    candidates = [
      cf_candidate,
      Map.get(headers, "x-real-ip"),
      rightmost_xff(Map.get(headers, "x-forwarded-for"))
    ]

    Enum.find_value(candidates, fn raw ->
      parse_strict_ip(raw)
    end)
  end

  defp rightmost_xff(xff) when is_binary(xff) and xff != "" do
    xff |> String.split(",") |> List.last() |> String.trim()
  end

  defp rightmost_xff(_), do: nil

  defp parse_strict_ip(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    if trimmed != "" and byte_size(trimmed) <= 64 and not String.contains?(trimmed, ["\r", "\n", "\0"]) do
      case :inet.parse_address(String.to_charlist(trimmed)) do
        {:ok, ip_tuple} -> ip_tuple
        _ -> nil
      end
    else
      nil
    end
  end

  defp parse_strict_ip(_), do: nil
end
