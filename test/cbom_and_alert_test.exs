defmodule PbaTlsWatchtower.CbomAndAlertTest do
  use ExUnit.Case, async: true

  alias PbaTlsWatchtower.AlertFormatter
  alias PbaTlsWatchtower.CbomExporter
  alias PbaTlsWatchtower.GradeCalculator
  alias PbaTlsWatchtower.TlsInspector

  defp pqc_ready_obs do
    %{
      target_id: "purposebuiltautomation.com:443",
      host: "purposebuiltautomation.com",
      port: 443,
      synthetic: false,
      status: "ok",
      resolved_ip: "172.67.175.171",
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
        subject_cn: "purposebuiltautomation.com",
        subject_dn: "CN=purposebuiltautomation.com",
        issuer_cn: "WE1",
        issuer_dn: "C=US, O=Google Trust Services, CN=WE1",
        serial_hex: "01",
        sans: ["purposebuiltautomation.com"],
        not_before: "2026-12-04T20:19:01Z",
        not_after: "2027-03-04T21:18:58Z",
        days_remaining: 67,
        expiry_status: "ok",
        key_algorithm: "ECDSA",
        key_bits: 256,
        key_label: "ECDSA-P-256",
        signature_algorithm: "SHA-256-ECDSA",
        self_signed: false,
        sha256_fingerprint: String.duplicate("b", 64)
      },
      latency_ms: 40,
      checked_at: "2026-12-27T20:00:00Z"
    }
    |> GradeCalculator.evaluate()
  end

  describe "CbomExporter.build_cbom/2" do
    test "emits valid CycloneDX 1.6 CBOM JSON with protocol, PQC KEX, cert, and weak algo components" do
      syn = TlsInspector.synthetic_observation()
      pqc = pqc_ready_obs()
      cbom = CbomExporter.build_cbom([pqc, syn])

      assert cbom["bomFormat"] == "CycloneDX"
      assert cbom["specVersion"] == "1.6"
      assert String.starts_with?(cbom["serialNumber"], "urn:uuid:")
      assert cbom["version"] == 1

      components = cbom["components"]
      assert length(components) == 9

      names = Enum.map(components, & &1["name"])
      assert "TLS-1.3" in names
      assert "X25519MLKEM768" in names
      assert "TLS-1.1" in names
      assert "RSA-1024" in names
      assert "SHA-1" in names

      kex_comp = Enum.find(components, &(&1["name"] == "X25519MLKEM768"))
      assert kex_comp["cryptoProperties"]["assetType"] == "algorithm"
      assert kex_comp["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 3

      # Verify JSON round-trip with Elixir 1.18 stdlib JSON
      encoded = JSON.encode!(cbom)
      assert {:ok, decoded} = JSON.decode(encoded)
      assert decoded["bomFormat"] == "CycloneDX"
    end
  end

  describe "AlertFormatter.format_preview/4" do
    test "generates dry-run metadata-only ntfy, slack, and json payloads" do
      syn = TlsInspector.synthetic_observation()
      pub_resolver = fn _ -> {:ok, [{1, 1, 1, 1}]} end

      assert {:ok, ntfy} =
               AlertFormatter.format_preview(syn, "ntfy", "https://ntfy.sh/pba-alerts",
                 resolver: pub_resolver
               )

      assert ntfy.dry_run == true
      assert ntfy.outbound_sent == false
      assert ntfy.payload.priority == 5
      assert String.contains?(ntfy.payload.title, "Grade F")

      assert {:ok, slack} = AlertFormatter.format_preview(syn, "slack", nil)
      assert is_list(slack.payload.blocks)

      assert {:ok, generic} = AlertFormatter.format_preview(syn, "json", nil)
      assert generic.payload.schema == "TlsWatchtowerAlert.v1"
      assert generic.payload.grade == "F"
    end

    test "blocks SSRF webhook URLs and unsupported formats" do
      syn = TlsInspector.synthetic_observation()
      priv_resolver = fn _ -> {:ok, [{169, 254, 169, 254}]} end

      assert {:error, :https_required} =
               AlertFormatter.format_preview(syn, "ntfy", "http://169.254.169.254/latest/meta-data/")

      assert {:error, :ssrf_blocked_ip} =
               AlertFormatter.format_preview(syn, "slack", "https://metadata.example.com/hook",
                 resolver: priv_resolver
               )

      assert {:error, :unsupported_alert_format} =
               AlertFormatter.format_preview(syn, "email", nil)
    end
  end
end
