defmodule PbaTlsWatchtower.SsrfGuardTest do
  use ExUnit.Case, async: true

  alias PbaTlsWatchtower.SsrfGuard

  describe "public_ip?/1 IPv4 SSRF blocking" do
    test "blocks loopback, RFC1918, link-local IMDS, CGNAT, multicast, reserved" do
      blocked_v4 = [
        {0, 0, 0, 0},
        {0, 1, 2, 3},
        {10, 0, 0, 1},
        {10, 255, 255, 254},
        {100, 64, 0, 1},
        {100, 127, 255, 254},
        {127, 0, 0, 1},
        {127, 255, 255, 254},
        {169, 254, 169, 254},
        {169, 254, 0, 1},
        {172, 16, 0, 1},
        {172, 31, 255, 254},
        {192, 0, 0, 1},
        {192, 0, 2, 1},
        {192, 168, 0, 1},
        {192, 168, 255, 254},
        {198, 18, 0, 1},
        {198, 51, 100, 1},
        {203, 0, 113, 1},
        {224, 0, 0, 1},
        {239, 255, 255, 250},
        {240, 0, 0, 1},
        {255, 255, 255, 255}
      ]

      for ip <- blocked_v4 do
        refute SsrfGuard.public_ip?(ip), "expected IPv4 #{inspect(ip)} to be blocked"
      end
    end

    test "allows genuine globally routable IPv4 unicast addresses" do
      for ip <- [{1, 1, 1, 1}, {8, 8, 8, 8}, {104, 21, 51, 12}, {172, 67, 175, 171}, {172, 15, 0, 1}, {172, 32, 0, 1}, {100, 63, 255, 255}, {100, 128, 0, 1}] do
        assert SsrfGuard.public_ip?(ip), "expected IPv4 #{inspect(ip)} to be allowed"
      end
    end
  end

  describe "public_ip?/1 IPv6 SSRF blocking" do
    test "blocks loopback, unspecified, ULA, link-local, multicast, IPv4-mapped, NAT64, 6to4, Teredo, doc" do
      blocked_v6 = [
        {0, 0, 0, 0, 0, 0, 0, 0},
        {0, 0, 0, 0, 0, 0, 0, 1},
        {0xFC00, 0, 0, 0, 0, 0, 0, 1},
        {0xFD12, 0x3456, 0x789A, 0, 0, 0, 0, 1},
        {0xFE80, 0, 0, 0, 0, 0, 0, 1},
        {0xFF02, 0, 0, 0, 0, 0, 0, 1},
        # ::ffff:127.0.0.1
        {0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001},
        # ::ffff:169.254.169.254
        {0, 0, 0, 0, 0, 0xFFFF, 0xA9FE, 0xA9FE},
        # NAT64 64:ff9b::127.0.0.1
        {0x0064, 0xFF9B, 0, 0, 0, 0, 0x7F00, 0x0001},
        # 6to4 2002:7f00:0001::1
        {0x2002, 0x7F00, 0x0001, 0, 0, 0, 0, 1},
        # Teredo 2001:0000::1
        {0x2001, 0x0000, 0x4136, 0xE378, 0, 0, 0, 1},
        # Documentation 2001:db8::1
        {0x2001, 0x0DB8, 0, 0, 0, 0, 0, 1}
      ]

      for ip <- blocked_v6 do
        refute SsrfGuard.public_ip?(ip), "expected IPv6 #{inspect(ip)} to be blocked"
      end
    end

    test "allows genuine Global Unicast IPv6 addresses" do
      for ip <- [
            {0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111},
            {0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888}
          ] do
        assert SsrfGuard.public_ip?(ip), "expected IPv6 #{inspect(ip)} to be allowed"
      end
    end
  end

  describe "parse_target/2 and resolve_and_pin/2" do
    test "rejects invalid hostnames, IP literals, internal TLDs, and non-443 ports" do
      bad_targets = [
        "",
        "localhost",
        "localhost:443",
        "127.0.0.1",
        "169.254.169.254",
        "[::1]:443",
        "::1",
        "metadata.google.internal",
        "router.local",
        "service.internal",
        "db.home.arpa",
        "https://example.com",
        "user@example.com",
        "example.com/path",
        "-bad.example.com",
        "bad-.example.com",
        "singlelabel",
        "example.com:8443",
        "example.com:22"
      ]

      for target <- bad_targets do
        assert {:error, _} = SsrfGuard.parse_target(target, allow_custom_ports: false),
               "expected #{inspect(target)} to be rejected"
      end
    end

    test "fails closed on DNS rebinding when ANY returned record is private" do
      mixed_resolver = fn _host ->
        {:ok, [{104, 21, 51, 12}, {169, 254, 169, 254}]}
      end

      assert {:error, :ssrf_blocked_ip} =
               SsrfGuard.resolve_and_pin("rebind.example.com", resolver: mixed_resolver)

      mapped_v6_resolver = fn _host ->
        {:ok, [{0, 0, 0, 0, 0, 0xFFFF, 0x7F00, 0x0001}]}
      end

      assert {:error, :ssrf_blocked_ip} =
               SsrfGuard.resolve_and_pin("rebind6.example.com", resolver: mapped_v6_resolver)
    end

    test "pins verified public IP tuple so downstream connect never re-resolves DNS" do
      public_resolver = fn "edge.example.com" ->
        {:ok, [{0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888}, {104, 21, 51, 12}]}
      end

      assert {:ok, pinned} =
               SsrfGuard.resolve_and_pin("EDGE.Example.Com", resolver: public_resolver)

      assert pinned.target_id == "edge.example.com:443"
      assert pinned.host == "edge.example.com"
      assert pinned.port == 443
      assert pinned.ip == {104, 21, 51, 12}
      assert pinned.ip_text == "104.21.51.12"
      assert pinned.family == :inet
    end
  end

  describe "validate_webhook_url/2" do
    test "blocks non-HTTPS, userinfo, custom ports, and private targets" do
      pub_resolver = fn _ -> {:ok, [{1, 1, 1, 1}]} end
      priv_resolver = fn _ -> {:ok, [{10, 0, 0, 5}]} end

      assert {:error, :https_required} =
               SsrfGuard.validate_webhook_url("http://ntfy.sh/topic", resolver: pub_resolver)

      assert {:error, :userinfo_not_allowed} =
               SsrfGuard.validate_webhook_url("https://user:pass@ntfy.sh/topic", resolver: pub_resolver)

      assert {:error, :port_not_allowed} =
               SsrfGuard.validate_webhook_url("https://ntfy.sh:8443/topic", resolver: pub_resolver)

      assert {:error, :ssrf_blocked_ip} =
               SsrfGuard.validate_webhook_url("https://internal.example.com/hook", resolver: priv_resolver)

      assert {:ok, "https://ntfy.sh/pba-tls-alerts"} =
               SsrfGuard.validate_webhook_url("https://ntfy.sh/pba-tls-alerts", resolver: pub_resolver)
    end
  end
end
