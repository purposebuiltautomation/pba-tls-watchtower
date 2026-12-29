defmodule PbaTlsWatchtower.Stage2SecurityHardeningTest do
  use ExUnit.Case, async: false

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.AlertFormatter
  alias PbaTlsWatchtower.CertParser
  alias PbaTlsWatchtower.Config
  alias PbaTlsWatchtower.FleetSupervisor
  alias PbaTlsWatchtower.HttpParser
  alias PbaTlsWatchtower.HttpServer
  alias PbaTlsWatchtower.RateLimiter
  alias PbaTlsWatchtower.SsrfGuard
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetSupervisor
  alias PbaTlsWatchtower.TlsInspector
  alias PbaTlsWatchtower.WebUi

  defp raw_request(port, raw_bytes) do
    {:ok, sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 2_000)
    :ok = :gen_tcp.send(sock, raw_bytes)
    resp = recv_all(sock, [])
    :gen_tcp.close(sock)
    parse_response(resp)
  end

  defp recv_all(sock, acc) do
    case :gen_tcp.recv(sock, 0, 2_000) do
      {:ok, chunk} -> recv_all(sock, [chunk | acc])
      {:error, :closed} -> acc |> Enum.reverse() |> IO.iodata_to_binary()
    end
  end

  defp parse_response(bin) do
    [head, body] = String.split(bin, "\r\n\r\n", parts: 2)
    [status_line | header_lines] = String.split(head, "\r\n")
    [_, code_str | _] = String.split(status_line, " ")

    headers =
      Map.new(header_lines, fn line ->
        [k, v] = String.split(line, ":", parts: 2)
        {String.downcase(String.trim(k)), String.trim(v)}
      end)

    %{status: String.to_integer(code_str), headers: headers, body: body}
  end

  describe "B1: Trusted proxy CIDR, CF-Connecting-IP, IPv6 /64, and isolated rate limiter" do
    test "ignores spoofed forwarded headers from untrusted peer IP even when trust_proxy=true" do
      trusted = SsrfGuard.parse_cidrs(["127.0.0.0/8", "::1/128"])
      untrusted_peer = {198, 51, 100, 99}

      headers = %{
        "cf-connecting-ip" => "203.0.113.5",
        "x-real-ip" => "203.0.113.6",
        "x-forwarded-for" => "203.0.113.7"
      }

      assert HttpServer.resolve_client_ip(untrusted_peer, headers, true, trusted, true) ==
               "198.51.100.99"
    end

    test "honors forwarded IP only from trusted proxy peer, respects opt-in CF header, falls back on invalid IP" do
      trusted = SsrfGuard.parse_cidrs(["127.0.0.0/8", "::1/128"])
      loopback_peer = {127, 0, 0, 1}

      headers = %{
        "cf-connecting-ip" => "1.1.1.1",
        "x-real-ip" => "8.8.8.8",
        "x-forwarded-for" => "9.9.9.9, 4.2.2.1"
      }

      # CF header disabled by default -> uses x-real-ip
      assert HttpServer.resolve_client_ip(loopback_peer, headers, true, trusted, false) == "8.8.8.8"
      # CF header opted in -> uses cf-connecting-ip
      assert HttpServer.resolve_client_ip(loopback_peer, headers, true, trusted, true) == "1.1.1.1"
      # Invalid forwarded IP falls back cleanly to peer IP
      assert HttpServer.resolve_client_ip(loopback_peer, %{"x-real-ip" => "not-an-ip"}, true, trusted, false) ==
               "127.0.0.1"
    end

    test "normalizes IPv6 client keys to /64 so rotating host bits shares one rate-limit bucket" do
      trusted = SsrfGuard.parse_cidrs(["127.0.0.0/8"])
      k1 = HttpServer.resolve_client_ip({127, 0, 0, 1}, %{"x-real-ip" => "2606:4700:4700:1234::1"}, true, trusted, false)
      k2 = HttpServer.resolve_client_ip({127, 0, 0, 1}, %{"x-real-ip" => "2606:4700:4700:1234:ffff:eeee:dddd:cccc"}, true, trusted, false)

      assert k1 == k2
      assert String.ends_with?(k1, "/64")
    end

    test "isolates read table saturation from write buckets and prunes expired buckets on demand" do
      RateLimiter.reset()
      # First prove on-demand expired-bucket pruning reclaims space when table is full
      short_opts = [max_read_buckets: 2, max_write_buckets: 2]
      assert :ok = RateLimiter.check(:read, "exp-a", 5, 25, short_opts)
      assert :ok = RateLimiter.check(:read, "exp-b", 5, 25, short_opts)
      Process.sleep(40)
      # Both prior buckets are now expired; on-demand prune reclaims them so exp-c succeeds!
      assert :ok = RateLimiter.check(:read, "exp-c", 5, 60_000, short_opts)

      RateLimiter.reset()
      # Now fill read table with live (unexpired) buckets; read cap saturates but write table is isolated!
      opts = [max_read_buckets: 2, max_write_buckets: 2]
      assert :ok = RateLimiter.check(:read, "ip-a", 5, 60_000, opts)
      assert :ok = RateLimiter.check(:read, "ip-b", 5, 60_000, opts)
      assert {:error, :rate_limited} = RateLimiter.check(:read, "ip-c", 5, 60_000, opts)
      assert :ok = RateLimiter.check(:inspect, "ip-c", 5, 60_000, opts)
    end
  end

  describe "B2: Slowloris shared monotonic deadline and chunked TCP frame assembly" do
    test "enforces shared monotonic deadline against slow byte-by-byte header drip (408)" do
      suffix = System.unique_integer([:positive])
      srv = String.to_atom("SlowlorisServer_#{suffix}")

      start_supervised!(
        {HttpServer,
         name: srv,
         bind_host: "127.0.0.1",
         port: 0,
         recv_timeout_ms: 250}
      )

      {:ok, port} = HttpServer.bound_port(srv)
      {:ok, sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 2_000)

      # Drip headers slowly so individual recv calls succeed, but total deadline exceeds 250ms
      :ok = :gen_tcp.send(sock, "GET /healthz HTTP/1.1\r\n")
      Process.sleep(100)
      _ = :gen_tcp.send(sock, "Host: 127.0.0.1\r\n")
      Process.sleep(100)
      _ = :gen_tcp.send(sock, "X-Slow: 1\r\n")
      Process.sleep(100)
      _ = :gen_tcp.send(sock, "X-Slow2: 2\r\n")

      raw_resp = recv_all(sock, [])
      :gen_tcp.close(sock)
      resp = parse_response(raw_resp)
      assert resp.status == 408
    end

    test "reassembles header boundary split across multiple TCP chunks cleanly" do
      suffix = System.unique_integer([:positive])
      srv = String.to_atom("SplitFrameServer_#{suffix}")
      start_supervised!({HttpServer, name: srv, bind_host: "127.0.0.1", port: 0})
      {:ok, port} = HttpServer.bound_port(srv)

      {:ok, sock} = :gen_tcp.connect({127, 0, 0, 1}, port, [:binary, active: false], 2_000)
      :ok = :gen_tcp.send(sock, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r")
      Process.sleep(15)
      :ok = :gen_tcp.send(sock, "\n")
      resp = parse_response(recv_all(sock, []))
      :gen_tcp.close(sock)

      assert resp.status == 200
    end
  end

  describe "B3 & W4: Strict HTTP/1.1 parser, Origin allowlist, and OPTIONS rejection" do
    test "rejects bare LF, NUL, whitespace before colon, +10 Content-Length, duplicate singletons, and OPTIONS" do
      assert {:error, 400, "invalid_header_characters"} =
               HttpParser.parse_head("GET /healthz HTTP/1.1\r\nHost: example.com\nX-Injected: 1")

      assert {:error, 400, "invalid_header_characters"} =
               HttpParser.parse_head("GET /healthz HTTP/1.1\r\nHost: example.com\r\nX-Nul: a\0b")

      assert {:error, 400, "malformed_header_name"} =
               HttpParser.parse_head("POST /api/inspect HTTP/1.1\r\nHost: example.com\r\nContent-Length : 2")

      assert {:error, 400, "invalid_content_length"} =
               HttpParser.parse_head("POST /api/inspect HTTP/1.1\r\nHost: example.com\r\nContent-Length: +10")

      assert {:error, 400, "duplicate_singleton_header"} =
               HttpParser.parse_head("GET /healthz HTTP/1.1\r\nHost: a.com\r\nHost: b.com")

      assert {:error, 400, "duplicate_singleton_header"} =
               HttpParser.parse_head("GET /healthz HTTP/1.1\r\nHost: a.com\r\nX-Real-IP: 1.1.1.1\r\nX-Real-IP: 2.2.2.2")

      assert {:error, 405, "method_not_allowed"} =
               HttpParser.parse_head("OPTIONS / HTTP/1.1\r\nHost: example.com")

      # Duplicate X-Forwarded-For is safely comma-joined rather than silently overwritten
      assert {:ok, req, 0} =
               HttpParser.parse_head("GET /healthz HTTP/1.1\r\nHost: a.com\r\nX-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2")

      assert req.headers["x-forwarded-for"] == "1.1.1.1, 2.2.2.2"
    end

    test "enforces exact application/json media type and strict PBA_ALLOWED_ORIGINS with zero Host fallback" do
      # Media type smuggling rejected
      assert {:error, 415, "json_content_type_required"} =
               HttpParser.validate_post_security(%{
                 headers: %{"content-type" => "application/json-evil", "host" => "example.com"}
               })

      assert :ok =
               HttpParser.validate_post_security(%{
                 headers: %{"content-type" => "application/json; charset=utf-8", "host" => "example.com"}
               })

      # Origin with path/query/userinfo/port mismatch rejected
      for bad_origin <- [
            "https://user@example.com",
            "https://@127.0.0.1:8080",
            "https://example.com/path",
            "https://example.com?a=1",
            "https://example.com#frag",
            "http://127.0.0.1"
          ] do
        assert {:error, 403, "origin_not_allowed"} =
                 HttpParser.validate_post_security(%{
                   headers: %{
                     "content-type" => "application/json",
                     "host" => "127.0.0.1:8080",
                     "origin" => bad_origin
                   }
                 }),
                 "expected #{bad_origin} to be rejected"
      end

      # When allowed_origins is non-empty, Host-matching origin NOT in list MUST be rejected!
      assert {:error, 403, "origin_not_allowed"} =
               HttpParser.validate_post_security(
                 %{
                   headers: %{
                     "content-type" => "application/json",
                     "host" => "evil.example.com",
                     "origin" => "https://evil.example.com"
                   }
                 },
                 ["https://purposebuiltautomation.com"]
               )

      assert :ok =
               HttpParser.validate_post_security(
                 %{
                   headers: %{
                     "content-type" => "application/json",
                     "host" => "purposebuiltautomation.com",
                     "origin" => "https://purposebuiltautomation.com"
                   }
                 },
                 ["https://purposebuiltautomation.com"]
               )
    end
  end

  describe "B4, W1, W3: UTF-8, DER cap, outbound cap, TLDs, 502 allowlist" do
    test "sanitize_text/2 scrubs invalid UTF-8 bytes so JSON.encode!/1 never crashes" do
      bad_bytes = <<0xFF, 0xFE, "CN=", 0x80, "bad", 0x1B, "[31m", "cert", 0x00, 0xC3, 0x28>>
      cleaned = PbaTlsWatchtower.sanitize_text(bad_bytes, 128)
      assert String.valid?(cleaned)
      assert cleaned == "CN=badcert("
      assert is_binary(JSON.encode!(%{subject_cn: cleaned}))
    end

    test "CertParser rejects oversized DER > 24 KiB before ASN.1 decoding" do
      oversized = :binary.copy(<<0x30>>, CertParser.max_der_bytes() + 1)
      assert {:error, :cert_too_large} = CertParser.parse_der(oversized)
    end

    test "blocks container/internal TLDs, 3fff::/20 doc range, >32 DNS IPs, private IP at index 20, and empty userinfo" do
      for host <- [
            "api.podman",
            "db.docker",
            "redis.svc",
            "kube.cluster",
            "nas.home",
            "vault.private",
            "service.consul",
            "box.localnet"
          ] do
        assert {:error, :invalid_or_blocked_host} = SsrfGuard.parse_target(host)
      end

      refute SsrfGuard.public_ip?({0x3FFF, 0x0001, 0, 0, 0, 0, 0, 1})
      refute SsrfGuard.public_ip?({0x3FFF, 0x0FFF, 0xFFFF, 0, 0, 0, 0, 1})

      # Private IP hidden after index 16 must STILL be caught (no silent truncation!)
      ips_with_hidden_private =
        Enum.map(1..20, fn i -> {1, 1, 1, i} end) ++ [{127, 0, 0, 1}]

      assert {:error, :ssrf_blocked_ip} =
               SsrfGuard.resolve_and_pin("multi.example.com", resolver: fn _ -> {:ok, ips_with_hidden_private} end)

      # > 32 DNS records fails closed
      too_many = Enum.map(1..35, fn i -> {1, 1, 1, i} end)

      assert {:error, :too_many_dns_records} =
               SsrfGuard.resolve_and_pin("many.example.com", resolver: fn _ -> {:ok, too_many} end)

      # Expired deadline fails closed immediately with :timeout
      past = System.monotonic_time(:millisecond) - 10
      assert {:error, :timeout} = SsrfGuard.resolve_and_pin("example.com", deadline_ms: past)

      # Empty userinfo https://@ntfy.sh/topic rejected
      assert {:error, :userinfo_not_allowed} =
               SsrfGuard.validate_webhook_url("https://@ntfy.sh/topic", resolver: fn _ -> {:ok, [{1, 1, 1, 1}]} end)

      # Non-string webhook_url cleanly returns {:error, :invalid_webhook_url}
      syn = TlsInspector.synthetic_observation()
      assert {:error, :invalid_webhook_url} = AlertFormatter.format_preview(syn, "ntfy", 12345)
      assert {:error, :invalid_webhook_url} = AlertFormatter.format_preview(syn, "ntfy", %{"bad" => true})
    end

    test "enforces 502 allowlist, outbound cap (503 Retry-After: 2), and non-string webhook (422)" do
      RateLimiter.reset()
      StateTable.reset()
      StateTable.put_snapshot(PbaTlsWatchtower.synthetic_target_id(), TlsInspector.synthetic_observation())

      parent = self()

      blocking_inspector = fn
        "slow.example.com", _opts ->
          send(parent, :probe_started)
          Process.sleep(200)
          {:error, {:weird_internal_dns_detail, "internal.corp.local"}}

        "err.example.com", _opts ->
          {:error, {:nxdomain_internal_secret_hint, "secret.podman"}}
      end

      suffix = System.unique_integer([:positive])
      srv = String.to_atom("OutboundCapServer_#{suffix}")

      start_supervised!(
        {HttpServer,
         name: srv,
         bind_host: "127.0.0.1",
         port: 0,
         max_outbound_probes: 1,
         inspector: blocking_inspector}
      )

      {:ok, port} = HttpServer.bound_port(srv)

      # 1. Unknown error never leaks internal strings
      err_body = ~s({"host":"err.example.com"})

      r_err =
        raw_request(
          port,
          "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(err_body)}\r\n\r\n#{err_body}"
        )

      assert r_err.status == 502
      assert JSON.decode!(r_err.body) == %{"error" => "tls_probe_failed"}

      # 2. Outbound concurrency cap = 1 returns 503 + Retry-After: 2 while /healthz stays 200
      slow_body = ~s({"host":"slow.example.com"})

      t1 =
        Task.async(fn ->
          raw_request(
            port,
            "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(slow_body)}\r\n\r\n#{slow_body}"
          )
        end)

      assert_receive :probe_started, 1_000

      r_503 =
        raw_request(
          port,
          "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(slow_body)}\r\n\r\n#{slow_body}"
        )

      assert r_503.status == 503
      assert r_503.headers["retry-after"] == "2"

      r_health = raw_request(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
      assert r_health.status == 200
      _ = Task.await(t1, 2_000)

      # 3. Non-string webhook_url returns 422 instead of 500
      bad_wh = ~s({"target_id":"synthetic://expired-rsa1024-demo","format":"ntfy","webhook_url":12345})

      r_422 =
        raw_request(
          port,
          "POST /api/alert-preview HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(bad_wh)}\r\n\r\n#{bad_wh}"
        )

      assert r_422.status == 422
      assert JSON.decode!(r_422.body) == %{"error" => "invalid_webhook_url"}
    end
  end

  describe "W2: Fault target validation before cooldown & :rest_for_one FleetSupervisor re-seeding" do
    test "invalid fault target returns 403 WITHOUT consuming global cooldown" do
      for {_, pid, _, _} <- DynamicSupervisor.which_children(TargetSupervisor) do
        DynamicSupervisor.terminate_child(TargetSupervisor, pid)
      end

      StateTable.reset()
      RateLimiter.reset()
      {:ok, _} = TargetSupervisor.start_target(PbaTlsWatchtower.synthetic_target_id(), initial_delay_ms: 5)
      Process.sleep(30)

      suffix = System.unique_integer([:positive])
      srv = String.to_atom("FaultOrderServer_#{suffix}")

      start_supervised!(
        {HttpServer,
         name: srv,
         bind_host: "127.0.0.1",
         port: 0,
         fault_cooldown_ms: 5_000}
      )

      {:ok, port} = HttpServer.bound_port(srv)

      bad = ~s({"target_id":"purposebuiltautomation.com:443"})
      syn = ~s({"target_id":"synthetic://expired-rsa1024-demo"})

      # Rejected invalid target must NOT trip cooldown
      r1 =
        raw_request(
          port,
          "POST /api/fault-test HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(bad)}\r\n\r\n#{bad}"
        )

      assert r1.status == 403

      # Immediate legitimate synthetic fault probe succeeds!
      r2 =
        raw_request(
          port,
          "POST /api/fault-test HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(syn)}\r\n\r\n#{syn}"
        )

      assert r2.status == 200

      # Immediate second synthetic probe hits global cooldown (429)
      r3 =
        raw_request(
          port,
          "POST /api/fault-test HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(syn)}\r\n\r\n#{syn}"
        )

      assert r3.status == 429
    end

    test "FleetSupervisor (:rest_for_one) automatically re-seeds workers if TargetSupervisor crashes" do
      suffix = System.unique_integer([:positive])
      reg = String.to_atom("RestForOneReg_#{suffix}")
      st = String.to_atom("RestForOneState_#{suffix}")
      rt = String.to_atom("RestForOneRestart_#{suffix}")
      st_srv = String.to_atom("RestForOneStateSrv_#{suffix}")
      tsup = String.to_atom("RestForOneTargetSup_#{suffix}")
      fsup = String.to_atom("RestForOneFleetSup_#{suffix}")

      start_supervised!({StateTable, name: st_srv, state_table: st, restart_table: rt})
      start_supervised!({Registry, keys: :unique, name: reg})

      stub_inspector = fn id, _ -> {:ok, %{TlsInspector.synthetic_observation() | target_id: id}} end

      start_supervised!(
        {FleetSupervisor,
         name: fsup,
         seed_targets: true,
         target_supervisor_opts: [name: tsup],
         seeder_opts: [
           targets: [PbaTlsWatchtower.synthetic_target_id()],
           target_opts: [
             supervisor: tsup,
             registry: reg,
             state_table: st,
             restart_table: rt,
             inspector: stub_inspector,
             initial_delay_ms: 10
           ]
         ]}
      )

      # Wait for initial seed
      Process.sleep(60)
      [{w1, _}] = Registry.lookup(reg, PbaTlsWatchtower.synthetic_target_id())
      tsup_pid1 = Process.whereis(tsup)
      assert is_pid(w1) and is_pid(tsup_pid1)

      # Kill TargetSupervisor itself; :rest_for_one must restart TargetSupervisor AND TargetSeeder!
      Process.exit(tsup_pid1, :kill)
      Process.sleep(100)

      tsup_pid2 = Process.whereis(tsup)
      assert is_pid(tsup_pid2) and tsup_pid2 != tsup_pid1
      [{w2, _}] = Registry.lookup(reg, PbaTlsWatchtower.synthetic_target_id())
      assert is_pid(w2) and w2 != w1 and Process.alive?(w2)
    end
  end

  describe "W4: Base-path validation, script JSON escaping, and opt-in Umami analytics" do
    test "Config.normalize_base_path/1 enforces strict regex and rejects injection attempts" do
      assert Config.normalize_base_path("/tls-watchtower") == "/tls-watchtower"
      assert Config.normalize_base_path("/tls-watchtower/") == "/tls-watchtower"
      assert Config.normalize_base_path("/a/b_1-c") == "/a/b_1-c"
      assert Config.normalize_base_path("/bad<script>") == ""
      assert Config.normalize_base_path("/a/../b") == ""
      assert Config.normalize_base_path("/foo\"bar") == ""
      assert Config.normalize_base_path("/") == ""
    end

    test "WebUi omits Umami by default, escapes < in embedded JSON, and emits nonce-authenticated Umami when enabled" do
      html_default = WebUi.render_html("/tls-watchtower", "nonce123", true)
      refute String.contains?(html_default, "analytics.purposebuiltautomation.com")
      refute String.contains?(html_default, "data-website-id")

      # Even if a raw string containing < were passed directly, escape_script_json neutralizes it
      html_esc = WebUi.render_html("</script>", "nonce123", true)
      assert String.contains?(html_esc, "\\u003c/script\\u003e")

      html_umami =
        WebUi.render_html("/tls-watchtower", "nonceABC", true,
          umami_script_url: "https://analytics.purposebuiltautomation.com/script.js",
          umami_website_id: "022c4db8-4abf-587b-a440-a93919ec3509"
        )

      assert String.contains?(html_umami, ~s(nonce="nonceABC"))
      assert String.contains?(html_umami, "https://analytics.purposebuiltautomation.com/script.js")
      assert String.contains?(html_umami, ~s(data-do-not-track="true"))
    end
  end
end
