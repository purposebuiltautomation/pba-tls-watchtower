defmodule PbaTlsWatchtower.GradeCalculator do
  @moduledoc """
  Pure functional CNSA 2.0 / NIST PQC Readiness evaluator and canonical SHA-256
  observation receipt generator.
  """

  alias PbaTlsWatchtower

  @spec evaluate(map()) :: map()
  def evaluate(obs) when is_map(obs) do
    findings = collect_findings(obs)
    {grade, score, cnsa_status} = compute_grade_and_score(obs, findings)

    receipt_payload = %{
      schema: "TlsWatchtowerObservationReceipt.v1",
      target_id: obs.target_id,
      tls_version: obs.tls_version,
      cipher_suite: obs.cipher_suite,
      key_exchange_group: obs.key_exchange_group,
      pqc_hybrid: obs.pqc_hybrid,
      chain_verified: obs.chain_verified,
      hostname_verified: obs.hostname_verified,
      cert_subject_cn: obs.cert.subject_cn,
      cert_issuer_cn: obs.cert.issuer_cn,
      cert_not_after: obs.cert.not_after,
      cert_key_label: obs.cert.key_label,
      cert_signature_algorithm: obs.cert.signature_algorithm,
      cert_sha256_fingerprint: obs.cert.sha256_fingerprint,
      grade: grade,
      score: score,
      cnsa20_status: cnsa_status
    }

    receipt_sha256 = PbaTlsWatchtower.sha256_canonical(receipt_payload)

    obs
    |> Map.put(:grade, grade)
    |> Map.put(:score, score)
    |> Map.put(:cnsa20_status, cnsa_status)
    |> Map.put(:findings, findings)
    |> Map.put(:observation_receipt_sha256, receipt_sha256)
  end

  defp collect_findings(obs) do
    cert = obs.cert
    findings = []

    findings =
      cond do
        cert.days_remaining <= 0 ->
          [
            finding(
              "TLS-CERT-EXPIRED",
              "critical",
              "fail",
              "Leaf X.509 certificate expired #{abs(cert.days_remaining)} days ago (#{cert.not_after}).",
              "Rotate the certificate immediately and enable automated ACME renewal."
            )
            | findings
          ]

        cert.days_remaining <= 14 ->
          [
            finding(
              "TLS-CERT-EXPIRY-CRITICAL",
              "high",
              "fail",
              "Leaf X.509 certificate expires in #{cert.days_remaining} days (threshold <= 14d).",
              "Renew certificate immediately before outage."
            )
            | findings
          ]

        cert.days_remaining <= 30 ->
          [
            finding(
              "TLS-CERT-EXPIRY-WARN",
              "medium",
              "warn",
              "Leaf X.509 certificate expires in #{cert.days_remaining} days (threshold <= 30d).",
              "Schedule certificate renewal and verify automated renewal jobs."
            )
            | findings
          ]

        true ->
          findings
      end

    findings =
      if not obs.chain_verified do
        [
          finding(
            "TLS-CHAIN-UNVERIFIED",
            "critical",
            "fail",
            "X.509 trust chain verification failed (#{obs.verify_error || "untrusted"}).",
            "Install the complete trusted intermediate chain from a public CA."
          )
          | findings
        ]
      else
        findings
      end

    findings =
      if not obs.hostname_verified do
        [
          finding(
            "TLS-HOSTNAME-MISMATCH",
            "critical",
            "fail",
            "Leaf certificate SAN/CN does not match requested hostname.",
            "Issue a certificate whose Subject Alternative Names include the exact hostname."
          )
          | findings
        ]
      else
        findings
      end

    findings =
      cond do
        obs.tls_version in ["TLS-1.0", "TLS-1.1", "SSLv3"] ->
          [
            finding(
              "TLS-PROTOCOL-LEGACY",
              "critical",
              "fail",
              "Negotiated deprecated protocol #{obs.tls_version} (RFC 8996 prohibited).",
              "Disable TLS 1.0/1.1 and enforce TLS 1.3."
            )
            | findings
          ]

        obs.tls_version == "TLS-1.2" ->
          [
            finding(
              "TLS-PROTOCOL-12",
              "medium",
              "warn",
              "Negotiated TLS 1.2 without TLS 1.3 PQC hybrid key exchange support.",
              "Enable TLS 1.3 with X25519MLKEM768 hybrid key exchange."
            )
            | findings
          ]

        true ->
          findings
      end

    findings =
      if cert.key_algorithm == "RSA" and cert.key_bits > 0 and cert.key_bits < 2048 do
        [
          finding(
            "TLS-KEY-WEAK-RSA",
            "critical",
            "fail",
            "Weak RSA-#{cert.key_bits} leaf key is below NIST minimum 2048 bits.",
            "Replace with ECDSA P-256/P-384 or RSA-3072+ and plan ML-DSA migration."
          )
          | findings
        ]
      else
        findings
      end

    findings =
      if String.starts_with?(cert.signature_algorithm, "SHA-1") or
           String.starts_with?(cert.signature_algorithm, "MD5") do
        [
          finding(
            "TLS-SIG-LEGACY-HASH",
            "critical",
            "fail",
            "Certificate signed with collision-broken #{cert.signature_algorithm}.",
            "Re-issue certificate using SHA-256/SHA-384 signatures."
          )
          | findings
        ]
      else
        findings
      end

    findings =
      if not obs.pqc_hybrid do
        [
          finding(
            "TLS-KEX-CLASSICAL-ONLY",
            "medium",
            "warn",
            "Classical key exchange (#{obs.key_exchange_group}) lacks Harvest-Now-Decrypt-Later protection.",
            "Enable TLS 1.3 X25519MLKEM768 (NIST FIPS 203 hybrid) at the edge proxy or CDN."
          )
          | findings
        ]
      else
        [
          finding(
            "TLS-KEX-PQC-HYBRID",
            "info",
            "pass",
            "Negotiated NIST PQC hybrid key exchange #{obs.key_exchange_group} over #{obs.tls_version}.",
            "Maintain hybrid ML-KEM transport and track certificate ML-DSA migration milestones."
          )
          | findings
        ]
      end

    Enum.reverse(findings)
  end

  defp compute_grade_and_score(obs, findings) do
    cert = obs.cert

    has_critical_fail? =
      cert.days_remaining <= 0 or
        not obs.chain_verified or
        not obs.hostname_verified or
        obs.tls_version in ["TLS-1.0", "TLS-1.1", "SSLv3"] or
        (cert.key_algorithm == "RSA" and cert.key_bits > 0 and cert.key_bits < 2048) or
        String.starts_with?(cert.signature_algorithm, "SHA-1") or
        String.starts_with?(cert.signature_algorithm, "MD5")

    cond do
      has_critical_fail? ->
        fail_count = Enum.count(findings, &(&1.policy_severity == "fail"))
        score = max(0, 35 - fail_count * 10)
        {"F", score, "prohibited"}

      cert.days_remaining <= 14 ->
        {"D", 50, "urgent-renewal"}

      cert.days_remaining <= 30 or obs.tls_version == "TLS-1.2" ->
        {"C", 68, "transition-required"}

      obs.tls_version == "TLS-1.3" and obs.pqc_hybrid ->
        {"A", 98, "pqc-hybrid-ready"}

      obs.tls_version == "TLS-1.3" ->
        {"B", 82, "classical-tls13"}

      true ->
        {"C", 65, "transition-required"}
    end
  end

  defp finding(rule_id, severity, policy_severity, message, remediation) do
    %{
      rule_id: rule_id,
      severity: severity,
      policy_severity: policy_severity,
      message: message,
      remediation: remediation
    }
  end
end
