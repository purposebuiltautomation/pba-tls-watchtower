defmodule PbaTlsWatchtower.CbomExporter do
  @moduledoc """
  Pure functional CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) exporter.

  Emits strictly validated CycloneDX 1.6 `cryptographic-asset` components
  (protocols, key exchange algorithms, X.509 certificates, and leaf key/signature
  algorithms) engineered for direct schema-clean cross-tool diffing inside
  `pba-cbom-diff`.
  """

  alias PbaTlsWatchtower

  @max_components 10_000

  @spec build_cbom([map()], keyword()) :: map()
  def build_cbom(observations, opts \\ []) when is_list(observations) do
    app_name = Keyword.get(opts, :name, "pba-tls-watchtower-fleet")
    timestamp = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

    components =
      observations
      |> Enum.filter(&(Map.get(&1, :status) == "ok" and is_map(Map.get(&1, :cert))))
      |> Enum.flat_map(&observation_to_components/1)
      |> Enum.take(@max_components)

    serial_seed =
      observations
      |> Enum.map(&Map.get(&1, :observation_receipt_sha256, ""))
      |> Enum.sort()
      |> Enum.join(":")

    serial_uuid = deterministic_uuid5(serial_seed)

    fail_count =
      Enum.count(components, fn c ->
        prop_value(c, "pba:policy_severity") == "fail"
      end)

    warn_count =
      Enum.count(components, fn c ->
        prop_value(c, "pba:policy_severity") == "warn"
      end)

    pass_count = max(0, length(components) - fail_count - warn_count)
    policy_status = if fail_count > 0, do: "fail", else: if(warn_count > 0, do: "warn", else: "pass")

    %{
      "bomFormat" => "CycloneDX",
      "specVersion" => "1.6",
      "serialNumber" => "urn:uuid:" <> serial_uuid,
      "version" => 1,
      "metadata" => %{
        "timestamp" => timestamp,
        "tools" => %{
          "components" => [
            %{
              "type" => "application",
              "name" => "pba-tls-watchtower",
              "version" => PbaTlsWatchtower.version(),
              "publisher" => "PurposeBuiltAutomation"
            }
          ]
        },
        "component" => %{
          "type" => "application",
          "name" => app_name
        },
        "properties" => [
          %{"name" => "pba:risk_profile", "value" => "cnsa20"},
          %{"name" => "pba:policy_status", "value" => policy_status},
          %{"name" => "pba:target_count", "value" => Integer.to_string(length(observations))},
          %{"name" => "pba:fail_count", "value" => Integer.to_string(fail_count)},
          %{"name" => "pba:warn_count", "value" => Integer.to_string(warn_count)},
          %{"name" => "pba:pass_count", "value" => Integer.to_string(pass_count)}
        ]
      },
      "components" => components
    }
  end

  defp observation_to_components(obs) do
    cert = obs.cert
    slug = ref_slug(obs.target_id)
    finding_path = obs.target_id

    protocol_comp = build_protocol_component(obs, slug, finding_path)
    kex_comp = build_kex_component(obs, slug, finding_path)
    cert_comp = build_cert_component(obs, cert, slug, finding_path)
    key_comp = build_key_component(obs, cert, slug, finding_path)
    sig_comps = build_weak_sig_component(obs, cert, slug, finding_path)

    [protocol_comp, kex_comp, cert_comp, key_comp | sig_comps]
  end

  defp build_protocol_component(obs, slug, finding_path) do
    ver =
      case obs.tls_version do
        "TLS-1.3" -> "1.3"
        "TLS-1.2" -> "1.2"
        "TLS-1.1" -> "1.1"
        "TLS-1.0" -> "1.0"
        other -> other
      end

    policy_sev =
      case ver do
        "1.3" -> "pass"
        "1.2" -> "warn"
        _ -> "fail"
      end

    %{
      "type" => "cryptographic-asset",
      "bom-ref" => "tls-proto-#{slug}",
      "name" => obs.tls_version,
      "description" => "Negotiated #{obs.tls_version} (#{obs.cipher_suite}) on #{obs.target_id}",
      "cryptoProperties" => %{
        "assetType" => "protocol",
        "protocolProperties" => %{
          "type" => "tls",
          "version" => ver
        }
      },
      "properties" => [
        %{"name" => "pba:policy_severity", "value" => policy_sev},
        %{"name" => "pba:finding_path", "value" => finding_path},
        %{"name" => "pba:rule_id", "value" => "TLS-PROTOCOL"},
        %{"name" => "pba:cipher_suite", "value" => obs.cipher_suite},
        %{
          "name" => "pba:nist_guidance",
          "value" => "NIST SP 800-52 Rev 2 and CNSA 2.0 require TLS 1.3 with hybrid PQC key exchange."
        },
        %{
          "name" => "pba:remediation",
          "value" => "Enforce TLS 1.3 and disable legacy TLS 1.0/1.1 protocols."
        }
      ]
    }
  end

  defp build_kex_component(obs, slug, finding_path) do
    pqc? = Map.get(obs, :pqc_hybrid, false)
    qsl = Map.get(obs, :nist_quantum_security_level, 0)
    kex_name = Map.get(obs, :key_exchange_group, "X25519")

    {primitive, classical_bits, policy_sev, guidance, remediation} =
      if pqc? do
        {
          "kem",
          192,
          "pass",
          "NIST FIPS 203 hybrid ML-KEM key exchange protects against Harvest-Now-Decrypt-Later.",
          "Maintain hybrid PQC key exchange policy at the TLS edge."
        }
      else
        {
          "key-agree",
          if(String.contains?(kex_name, "RSA-1024"), do: 80, else: 128),
          if(String.contains?(kex_name, "RSA-1024"), do: "fail", else: "warn"),
          "Classical key exchange is vulnerable to Shor's algorithm (Harvest-Now-Decrypt-Later).",
          "Enable X25519MLKEM768 (0x11EC) TLS 1.3 hybrid key exchange at the edge."
        }
      end

    %{
      "type" => "cryptographic-asset",
      "bom-ref" => "tls-kex-#{slug}",
      "name" => kex_name,
      "description" => "Negotiated TLS key exchange group #{kex_name} on #{obs.target_id}",
      "cryptoProperties" => %{
        "assetType" => "algorithm",
        "algorithmProperties" => %{
          "primitive" => primitive,
          "executionEnvironment" => "network-tls-edge",
          "cryptoFunctions" => ["encapsulate", "keyderive"],
          "classicalSecurityLevel" => classical_bits,
          "nistQuantumSecurityLevel" => qsl
        }
      },
      "properties" => [
        %{"name" => "pba:policy_severity", "value" => policy_sev},
        %{"name" => "pba:finding_path", "value" => finding_path},
        %{"name" => "pba:rule_id", "value" => "TLS-KEX-GROUP"},
        %{"name" => "pba:nist_guidance", "value" => guidance},
        %{"name" => "pba:remediation", "value" => remediation}
      ]
    }
  end

  defp build_cert_component(obs, cert, slug, finding_path) do
    expired? = cert.days_remaining <= 0

    policy_sev =
      cond do
        expired? or not obs.chain_verified -> "fail"
        cert.days_remaining <= 30 -> "warn"
        true -> "pass"
      end

    %{
      "type" => "cryptographic-asset",
      "bom-ref" => "tls-cert-#{slug}",
      "name" => "X509-#{cert.key_label}-#{cert.subject_cn}",
      "description" =>
        "Leaf X.509 certificate for #{cert.subject_cn} issued by #{cert.issuer_cn} (#{cert.days_remaining}d remaining)",
      "cryptoProperties" => %{
        "assetType" => "certificate",
        "certificateProperties" => %{
          "subjectName" => cert.subject_dn,
          "issuerName" => cert.issuer_dn,
          "notValidBefore" => cert.not_before,
          "notValidAfter" => cert.not_after,
          "signatureAlgorithmRef" => cert.signature_algorithm,
          "subjectPublicKeyRef" => cert.key_label,
          "certificateFormat" => "X.509",
          "certificateExtension" => "der"
        }
      },
      "properties" => [
        %{"name" => "pba:policy_severity", "value" => policy_sev},
        %{"name" => "pba:cert_expired", "value" => if(expired?, do: "true", else: "false")},
        %{"name" => "pba:days_remaining", "value" => Integer.to_string(cert.days_remaining)},
        %{"name" => "pba:chain_verified", "value" => if(obs.chain_verified, do: "true", else: "false")},
        %{"name" => "pba:finding_path", "value" => finding_path},
        %{"name" => "pba:rule_id", "value" => "TLS-X509-LEAF"},
        %{
          "name" => "pba:nist_guidance",
          "value" => "Maintain automated certificate renewal and prepare PKI transition toward ML-DSA (FIPS 204)."
        },
        %{
          "name" => "pba:remediation",
          "value" => "Automate short-lived ACME renewal and enforce trusted CA chains."
        }
      ]
    }
  end

  defp build_key_component(_obs, cert, slug, finding_path) do
    weak_rsa? = cert.key_algorithm == "RSA" and cert.key_bits > 0 and cert.key_bits < 2048

    classical_bits =
      cond do
        cert.key_algorithm == "RSA" and cert.key_bits >= 3072 -> 128
        cert.key_algorithm == "RSA" and cert.key_bits >= 2048 -> 112
        cert.key_algorithm == "RSA" -> 80
        cert.key_bits >= 384 -> 192
        cert.key_bits >= 256 -> 128
        true -> 112
      end

    policy_sev = if weak_rsa?, do: "fail", else: "warn"

    %{
      "type" => "cryptographic-asset",
      "bom-ref" => "tls-key-#{slug}",
      "name" => cert.key_label,
      "description" => "Leaf public key #{cert.key_label} (#{cert.signature_algorithm}) on #{finding_path}",
      "cryptoProperties" => %{
        "assetType" => "algorithm",
        "algorithmProperties" => %{
          "primitive" => "signature",
          "parameterSetIdentifier" => Integer.to_string(cert.key_bits),
          "executionEnvironment" => "network-tls-edge",
          "cryptoFunctions" => ["verify"],
          "classicalSecurityLevel" => classical_bits,
          "nistQuantumSecurityLevel" => 0
        }
      },
      "properties" => [
        %{"name" => "pba:policy_severity", "value" => policy_sev},
        %{"name" => "pba:finding_path", "value" => finding_path},
        %{"name" => "pba:rule_id", "value" => "TLS-CERT-PUBKEY"},
        %{
          "name" => "pba:nist_guidance",
          "value" =>
            if(weak_rsa?,
              do: "RSA keys below 2048 bits are classically broken and prohibited.",
              else: "Classical RSA/ECDSA leaf signatures require staged ML-DSA (FIPS 204) migration."
            )
        },
        %{
          "name" => "pba:remediation",
          "value" =>
            if(weak_rsa?,
              do: "Immediately rotate leaf certificate to ECDSA P-256/P-384 or RSA-3072+.",
              else: "Track CA support for ML-DSA leaf certificates under CNSA 2.0 timelines."
            )
        }
      ]
    }
  end

  defp build_weak_sig_component(_obs, cert, slug, finding_path) do
    cond do
      String.starts_with?(cert.signature_algorithm, "SHA-1") ->
        [
          %{
            "type" => "cryptographic-asset",
            "bom-ref" => "tls-sig-#{slug}",
            "name" => "SHA-1",
            "description" => "Weak certificate signature #{cert.signature_algorithm} on #{finding_path}",
            "cryptoProperties" => %{
              "assetType" => "algorithm",
              "algorithmProperties" => %{
                "primitive" => "hash",
                "executionEnvironment" => "network-tls-edge",
                "cryptoFunctions" => ["digest"],
                "classicalSecurityLevel" => 63,
                "nistQuantumSecurityLevel" => 0
              }
            },
            "properties" => [
              %{"name" => "pba:policy_severity", "value" => "fail"},
              %{"name" => "pba:finding_path", "value" => finding_path},
              %{"name" => "pba:rule_id", "value" => "TLS-SIG-SHA1"},
              %{"name" => "pba:nist_guidance", "value" => "SHA-1 certificate signatures are collision-broken."},
              %{"name" => "pba:remediation", "value" => "Re-issue leaf certificate using SHA-256 or SHA-384."}
            ]
          }
        ]

      String.starts_with?(cert.signature_algorithm, "MD5") ->
        [
          %{
            "type" => "cryptographic-asset",
            "bom-ref" => "tls-sig-#{slug}",
            "name" => "MD5",
            "description" => "Broken certificate signature #{cert.signature_algorithm} on #{finding_path}",
            "cryptoProperties" => %{
              "assetType" => "algorithm",
              "algorithmProperties" => %{
                "primitive" => "hash",
                "executionEnvironment" => "network-tls-edge",
                "cryptoFunctions" => ["digest"],
                "classicalSecurityLevel" => 0,
                "nistQuantumSecurityLevel" => 0
              }
            },
            "properties" => [
              %{"name" => "pba:policy_severity", "value" => "fail"},
              %{"name" => "pba:finding_path", "value" => finding_path},
              %{"name" => "pba:rule_id", "value" => "TLS-SIG-MD5"},
              %{"name" => "pba:nist_guidance", "value" => "MD5 certificate signatures are critically broken."},
              %{"name" => "pba:remediation", "value" => "Re-issue leaf certificate immediately using SHA-256 or SHA-384."}
            ]
          }
        ]

      true ->
        []
    end
  end

  defp prop_value(%{"properties" => props}, key) when is_list(props) do
    Enum.find_value(props, fn
      %{"name" => ^key, "value" => v} -> v
      _ -> nil
    end)
  end

  defp prop_value(_, _), do: nil

  defp ref_slug(target_id) do
    hash = :crypto.hash(:sha256, target_id) |> Base.encode16(case: :lower) |> String.slice(0, 12)
    clean = target_id |> String.replace(~r/[^a-zA-Z0-9]+/, "-") |> String.trim("-") |> String.slice(0, 32)
    "#{clean}-#{hash}"
  end

  defp deterministic_uuid5(seed) do
    <<a::binary-size(4), b::binary-size(2), c::16, d::16, e::binary-size(6), _::binary>> =
      :crypto.hash(:sha256, "pba-tls-watchtower-cbom:" <> seed)

    c_v5 = Bitwise.bor(Bitwise.band(c, 0x0FFF), 0x5000)
    d_var = Bitwise.bor(Bitwise.band(d, 0x3FFF), 0x8000)

    [
      Base.encode16(a, case: :lower),
      Base.encode16(b, case: :lower),
      String.pad_leading(Integer.to_string(c_v5, 16), 4, "0") |> String.downcase(),
      String.pad_leading(Integer.to_string(d_var, 16), 4, "0") |> String.downcase(),
      Base.encode16(e, case: :lower)
    ]
    |> Enum.join("-")
  end
end
