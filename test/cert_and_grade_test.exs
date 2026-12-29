defmodule PbaTlsWatchtower.CertAndGradeTest do
  use ExUnit.Case, async: true

  alias PbaTlsWatchtower.CertParser
  alias PbaTlsWatchtower.GradeCalculator
  alias PbaTlsWatchtower.PqcProbe
  alias PbaTlsWatchtower.TlsInspector

  defp base_obs(overrides \\ %{}) do
    base = %{
      target_id: "edge.example.com:443",
      host: "edge.example.com",
      port: 443,
      synthetic: false,
      status: "ok",
      resolved_ip: "104.21.51.12",
      tls_version: "TLS-1.3",
      cipher_suite: "TLS_AES_256_GCM_SHA384",
      key_exchange_group: "X25519MLKEM768",
      pqc_hybrid: true,
      nist_quantum_security_level: 3,
      chain_verified: true,
      hostname_verified: true,
      chain_depth: 2,
      verify_error: nil,
      cert: %{
        subject_cn: "edge.example.com",
        subject_dn: "CN=edge.example.com",
        issuer_cn: "WE1",
        issuer_dn: "C=US, O=Google Trust Services, CN=WE1",
        serial_hex: "01ab",
        sans: ["edge.example.com"],
        not_before: "2026-12-01T00:00:00Z",
        not_after: "2027-03-01T00:00:00Z",
        days_remaining: 65,
        expiry_status: "ok",
        key_algorithm: "ECDSA",
        key_bits: 256,
        key_label: "ECDSA-P-256",
        signature_algorithm: "SHA-256-ECDSA",
        self_signed: false,
        sha256_fingerprint: String.duplicate("a", 64)
      },
      latency_ms: 42,
      checked_at: "2026-12-27T20:00:00Z"
    }

    Map.merge(base, overrides)
  end

  describe "GradeCalculator.evaluate/1" do
    test "awards Grade A for TLS 1.3 + X25519MLKEM768 hybrid PQC + healthy cert" do
      res = GradeCalculator.evaluate(base_obs())
      assert res.grade == "A"
      assert res.score == 98
      assert res.cnsa20_status == "pqc-hybrid-ready"
      assert String.length(res.observation_receipt_sha256) == 64
      assert Enum.any?(res.findings, &(&1.rule_id == "TLS-KEX-PQC-HYBRID"))
    end

    test "awards Grade B for TLS 1.3 classical X25519 without PQC hybrid" do
      res =
        base_obs(%{
          key_exchange_group: "X25519",
          pqc_hybrid: false,
          nist_quantum_security_level: 0
        })
        |> GradeCalculator.evaluate()

      assert res.grade == "B"
      assert res.cnsa20_status == "classical-tls13"
      assert Enum.any?(res.findings, &(&1.rule_id == "TLS-KEX-CLASSICAL-ONLY"))
    end

    test "awards Grade C for warning expiry <= 30d or TLS 1.2" do
      warn_cert = Map.merge(base_obs().cert, %{days_remaining: 21, expiry_status: "warning"})
      res = GradeCalculator.evaluate(base_obs(%{cert: warn_cert}))
      assert res.grade == "C"
      assert Enum.any?(res.findings, &(&1.rule_id == "TLS-CERT-EXPIRY-WARN"))

      res_tls12 =
        base_obs(%{tls_version: "TLS-1.2", pqc_hybrid: false, key_exchange_group: "secp256r1"})
        |> GradeCalculator.evaluate()

      assert res_tls12.grade == "C"
      assert Enum.any?(res_tls12.findings, &(&1.rule_id == "TLS-PROTOCOL-12"))
    end

    test "awards Grade D for critical expiry <= 14d" do
      crit_cert = Map.merge(base_obs().cert, %{days_remaining: 9, expiry_status: "critical"})
      res = GradeCalculator.evaluate(base_obs(%{cert: crit_cert}))
      assert res.grade == "D"
      assert Enum.any?(res.findings, &(&1.rule_id == "TLS-CERT-EXPIRY-CRITICAL"))
    end

    test "awards Grade F for expired cert, RSA-1024 weak key, SHA-1 signature, or legacy TLS 1.1" do
      syn = TlsInspector.synthetic_observation()
      assert syn.grade == "F"
      assert syn.cnsa20_status == "prohibited"
      rule_ids = Enum.map(syn.findings, & &1.rule_id)
      assert "TLS-CERT-EXPIRED" in rule_ids
      assert "TLS-KEY-WEAK-RSA" in rule_ids
      assert "TLS-SIG-LEGACY-HASH" in rule_ids
      assert "TLS-PROTOCOL-LEGACY" in rule_ids
    end

    test "produces identical deterministic SHA-256 receipts for identical TLS metadata" do
      a = GradeCalculator.evaluate(base_obs(%{latency_ms: 10}))
      b = GradeCalculator.evaluate(base_obs(%{latency_ms: 99}))
      assert a.observation_receipt_sha256 == b.observation_receipt_sha256
    end
  end

  describe "CertParser expiry classification and OTP cert parsing" do
    test "classifies expiry thresholds accurately" do
      assert CertParser.classify_expiry(-5) == "expired"
      assert CertParser.classify_expiry(0) == "expired"
      assert CertParser.classify_expiry(1) == "critical"
      assert CertParser.classify_expiry(14) == "critical"
      assert CertParser.classify_expiry(15) == "warning"
      assert CertParser.classify_expiry(30) == "warning"
      assert CertParser.classify_expiry(31) == "ok"
    end

    test "decodes real DER certificate from OS trust store cleanly" do
      :public_key.cacerts_load()
      [{:cert, der, _} | _] = :public_key.cacerts_get()
      assert {:ok, parsed} = CertParser.parse_der(der)
      assert is_binary(parsed.subject_cn) and parsed.subject_cn != ""
      assert parsed.key_algorithm in ["RSA", "ECDSA", "Ed25519", "Ed448"]
      assert parsed.key_bits >= 256
      assert String.length(parsed.sha256_fingerprint) == 64
    end
  end

  describe "PqcProbe.parse_server_hello/1" do
    test "detects X25519MLKEM768 (0x11EC) HelloRetryRequest" do
      hrr_magic =
        Base.decode16!("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

      ext_sv = <<0x002B::16, 2::16, 0x0304::16>>
      ext_ks = <<0x0033::16, 2::16, 0x11EC::16>>
      exts = ext_sv <> ext_ks
      body = <<0x03, 0x03, hrr_magic::binary, 0, 0x1302::16, 0, byte_size(exts)::16, exts::binary>>
      hs = <<2, byte_size(body)::24, body::binary>>

      assert {:ok, parsed} = PqcProbe.parse_server_hello(hs)
      assert parsed.tls13_negotiated == true
      assert parsed.hello_retry_request == true
      assert parsed.key_exchange_group == "X25519MLKEM768"
      assert parsed.key_exchange_code == "0x11EC"
      assert parsed.pqc_hybrid == true
      assert parsed.nist_quantum_security_level == 3
      assert parsed.cipher_suite == "TLS_AES_256_GCM_SHA384"
    end

    test "detects classical X25519 (0x001D) ServerHello" do
      rnd = :crypto.strong_rand_bytes(32)
      ext_sv = <<0x002B::16, 2::16, 0x0304::16>>
      ext_ks = <<0x0033::16, 36::16, 0x001D::16, 32::16, :crypto.strong_rand_bytes(32)::binary>>
      exts = ext_sv <> ext_ks
      body = <<0x03, 0x03, rnd::binary, 0, 0x1301::16, 0, byte_size(exts)::16, exts::binary>>
      hs = <<2, byte_size(body)::24, body::binary>>

      assert {:ok, parsed} = PqcProbe.parse_server_hello(hs)
      assert parsed.tls13_negotiated == true
      assert parsed.hello_retry_request == false
      assert parsed.key_exchange_group == "X25519"
      assert parsed.pqc_hybrid == false
      assert parsed.nist_quantum_security_level == 0
    end

    test "rejects malformed handshake payload cleanly without raising" do
      assert {:error, :malformed_server_hello} = PqcProbe.parse_server_hello(<<0, 1, 2>>)
    end
  end
end
