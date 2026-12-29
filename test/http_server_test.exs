defmodule PbaTlsWatchtower.HttpServerTest do
  use ExUnit.Case, async: false

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.HttpParser
  alias PbaTlsWatchtower.HttpServer
  alias PbaTlsWatchtower.RateLimiter
  alias PbaTlsWatchtower.StateTable
  alias PbaTlsWatchtower.TargetSupervisor
  alias PbaTlsWatchtower.TlsInspector

  setup do
    for {_, pid, _, _} <- DynamicSupervisor.which_children(TargetSupervisor) do
      DynamicSupervisor.terminate_child(TargetSupervisor, pid)
    end

    StateTable.reset()
    RateLimiter.reset()

    # Ensure synthetic target worker is running for HTTP fault-test & alert-preview tests
    {:ok, _pid} = TargetSupervisor.start_target(PbaTlsWatchtower.synthetic_target_id(), initial_delay_ms: 5)
    Process.sleep(40)

    stub_inspector = fn host, opts ->
      # Always exercise real SSRF guard before returning a stubbed observation
      case PbaTlsWatchtower.SsrfGuard.parse_target(host, opts) do
        {:ok, %{target_id: id, host: h, port: p}} ->
          syn = TlsInspector.synthetic_observation()
          {:ok, %{syn | target_id: id, host: h, port: p, synthetic: false}}

        {:error, reason} ->
          {:error, reason}
      end
    end

    suffix = System.unique_integer([:positive])
    server_name = String.to_atom("TestHttpServer_#{suffix}")

    start_supervised!(
      {HttpServer,
       name: server_name,
       bind_host: "127.0.0.1",
       port: 0,
       base_path: "/tls-watchtower",
       demo_fault_probe: true,
       inspect_limit_per_min: 3,
       fault_cooldown_ms: 0,
       inspector: stub_inspector}
    )

    {:ok, port} = HttpServer.bound_port(server_name)
    {:ok, port: port}
  end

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

  test "serves HTML UI with strict security headers and per-request CSP nonce", %{port: port} do
    r1 = raw_request(port, "GET /tls-watchtower/ HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    r2 = raw_request(port, "GET /tls-watchtower/ HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")

    assert r1.status == 200
    assert r1.headers["x-frame-options"] == "DENY"
    assert r1.headers["x-content-type-options"] == "nosniff"
    assert r1.headers["referrer-policy"] == "no-referrer"
    assert String.contains?(r1.headers["content-security-policy"], "script-src 'nonce-")
    assert r1.headers["content-security-policy"] != r2.headers["content-security-policy"]
    assert String.contains?(r1.body, "PBA TLS Watchtower")
    refute String.contains?(r1.body, "\u2014")
  end

  test "serves /healthz, /api/targets, and /api/cbom cleanly", %{port: port} do
    h = raw_request(port, "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    assert h.status == 200
    {:ok, h_json} = JSON.decode(h.body)
    assert h_json["status"] == "ok"

    t = raw_request(port, "GET /tls-watchtower/api/targets HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    assert t.status == 200
    {:ok, t_json} = JSON.decode(t.body)
    assert is_list(t_json["targets"])

    c = raw_request(port, "GET /tls-watchtower/api/cbom?download=1 HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
    assert c.status == 200
    assert String.contains?(c.headers["content-type"], "application/vnd.cyclonedx+json")
    assert String.contains?(c.headers["content-disposition"], "pba-tls-watchtower.cbom.json")
    {:ok, c_json} = JSON.decode(c.body)
    assert c_json["bomFormat"] == "CycloneDX"
    assert c_json["specVersion"] == "1.6"
  end

  test "rejects oversized headers (431), oversized body (413), smuggling (400), traversal (404)", %{port: port} do
    big_header = String.duplicate("x", 9_000)

    r_431 =
      raw_request(
        port,
        "GET /healthz HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nX-Pad: #{big_header}\r\n\r\n"
      )

    assert r_431.status == 431

    r_413 =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: 40000\r\n\r\n"
      )

    assert r_413.status == 413

    r_te =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nTransfer-Encoding: chunked\r\n\r\n"
      )

    assert r_te.status == 400

    r_dup_cl =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}"
      )

    assert r_dup_cl.status == 400

    for trav <- ["/../etc/passwd", "/%2e%2e/secret", "/tls-watchtower/..%2fetc/passwd"] do
      r_trav = raw_request(port, "GET #{trav} HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\n\r\n")
      assert r_trav.status == 404, "expected 404 for #{trav}, got #{r_trav.status}"
    end
  end

  test "enforces CSRF Origin, Sec-Fetch-Site, and JSON Content-Type on POST endpoints", %{port: port} do
    body = ~s({"host":"example.com"})

    r_bad_origin =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nOrigin: https://evil.attacker.example\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n\r\n#{body}"
      )

    assert r_bad_origin.status == 403

    r_cross_site =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nSec-Fetch-Site: cross-site\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(body)}\r\n\r\n#{body}"
      )

    assert r_cross_site.status == 403

    r_bad_ct =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: text/plain\r\nContent-Length: #{byte_size(body)}\r\n\r\n#{body}"
      )

    assert r_bad_ct.status == 415
  end

  test "enforces SSRF rejection (422) and per-IP rate limiting (429) on POST /api/inspect", %{port: port} do
    bad_body = ~s({"host":"169.254.169.254"})

    r_ssrf =
      raw_request(
        port,
        "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nOrigin: http://127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(bad_body)}\r\n\r\n#{bad_body}"
      )

    assert r_ssrf.status == 422

    ok_body = ~s({"host":"example.com"})

    req =
      "POST /api/inspect HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nOrigin: http://127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(ok_body)}\r\n\r\n#{ok_body}"

    # Limit is 3/min and 1 already consumed above -> next 2 pass, 4th gets 429
    assert raw_request(port, req).status == 200
    assert raw_request(port, req).status == 200
    assert raw_request(port, req).status == 429
  end

  test "POST /api/fault-test proves synthetic worker respawn and blocks non-synthetic targets", %{port: port} do
    bad_body = ~s({"target_id":"purposebuiltautomation.com:443"})

    r_forbid =
      raw_request(
        port,
        "POST /api/fault-test HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(bad_body)}\r\n\r\n#{bad_body}"
      )

    assert r_forbid.status == 403

    syn_body = ~s({"target_id":"synthetic://expired-rsa1024-demo"})

    r_ok =
      raw_request(
        port,
        "POST /api/fault-test HTTP/1.1\r\nHost: 127.0.0.1:#{port}\r\nContent-Type: application/json\r\nContent-Length: #{byte_size(syn_body)}\r\n\r\n#{syn_body}"
      )

    assert r_ok.status == 200
    {:ok, proof} = JSON.decode(r_ok.body)
    assert proof["pid_changed"] == true
    assert proof["siblings_unchanged"] == true
    assert proof["restart_count"] >= 1
  end

  test "HttpParser rejects >40 headers cleanly" do
    many_headers =
      Enum.map_join(1..42, "\r\n", fn i -> "X-H-#{i}: v" end)

    raw = "GET /healthz HTTP/1.1\r\nHost: example.com\r\n" <> many_headers
    assert {:error, 431, "too_many_headers"} = HttpParser.parse_head(raw)
  end
end
