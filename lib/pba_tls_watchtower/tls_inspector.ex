defmodule PbaTlsWatchtower.TlsInspector do
  @moduledoc """
  IP-pinned TLS handshake and X.509 certificate inspector powered by Erlang/OTP
  `:ssl` and `:public_key`, combined with pure-Elixir TLS 1.3 PQC hybrid group
  detection (`PbaTlsWatchtower.PqcProbe`) under a single shared monotonic
  deadline (`<= 5_000 ms`).
  """

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.CertParser
  alias PbaTlsWatchtower.GradeCalculator
  alias PbaTlsWatchtower.PqcProbe
  alias PbaTlsWatchtower.SsrfGuard

  @synthetic_id PbaTlsWatchtower.synthetic_target_id()
  @max_total_timeout_ms 5_000
  @max_handshake_size 32_768

  @spec inspect_target(String.t(), keyword()) :: {:ok, map()} | {:error, atom()}
  def inspect_target(raw_target, opts \\ [])

  def inspect_target(@synthetic_id, _opts) do
    {:ok, synthetic_observation()}
  end

  def inspect_target(raw_target, opts) when is_binary(raw_target) do
    requested_timeout =
      Keyword.get(
        opts,
        :timeout_ms,
        Application.get_env(:pba_tls_watchtower, :probe_timeout_ms, 4_000)
      )

    total_budget = min(max(requested_timeout, 500), @max_total_timeout_ms)
    t0 = System.monotonic_time(:millisecond)
    deadline = t0 + total_budget

    with {:ok, pinned} <- SsrfGuard.resolve_and_pin(raw_target, Keyword.put(opts, :deadline_ms, deadline)),
         {:ok, tls_data} <- perform_pinned_tls_handshake(pinned, deadline) do
      pqc_data = maybe_run_pqc_probe(pinned, tls_data, deadline)

      latency_ms = max(1, System.monotonic_time(:millisecond) - t0)
      checked_at = DateTime.utc_now() |> DateTime.truncate(:second) |> DateTime.to_iso8601()

      {kex_group, pqc_hybrid, nist_qsl} = resolve_kex_info(tls_data, pqc_data)

      obs =
        %{
          target_id: pinned.target_id,
          host: pinned.host,
          port: pinned.port,
          synthetic: false,
          status: "ok",
          resolved_ip: pinned.ip_text,
          tls_version: tls_data.tls_version,
          cipher_suite: tls_data.cipher_suite,
          key_exchange_group: kex_group,
          pqc_hybrid: pqc_hybrid,
          nist_quantum_security_level: nist_qsl,
          chain_verified: tls_data.chain_verified,
          hostname_verified: tls_data.hostname_verified,
          chain_depth: tls_data.chain_depth,
          verify_error: tls_data.verify_error,
          cert: tls_data.cert,
          latency_ms: latency_ms,
          checked_at: checked_at
        }
        |> GradeCalculator.evaluate()

      {:ok, obs}
    end
  end

  @doc """
  Deterministic offline synthetic observation modeling an expired RSA-1024 /
  SHA-1 legacy edge certificate. Makes zero network calls and serves as a safe
  target for both expiry-alert previews and live OTP fault-isolation proofs.
  """
  @spec synthetic_observation() :: map()
  def synthetic_observation do
    now = DateTime.utc_now() |> DateTime.truncate(:second)
    expired_at = DateTime.add(now, -19 * 86_400, :second)
    issued_at = DateTime.add(now, -384 * 86_400, :second)

    cert = %{
      subject_cn: "legacy-edge-demo.synthetic.invalid",
      subject_dn: "CN=legacy-edge-demo.synthetic.invalid, O=Synthetic Test Fixture",
      issuer_cn: "Synthetic Legacy Demo CA",
      issuer_dn: "CN=Synthetic Legacy Demo CA, O=Synthetic Test Fixture",
      serial_hex: "00deadbeef20261227",
      sans: ["legacy-edge-demo.synthetic.invalid"],
      not_before: DateTime.to_iso8601(issued_at),
      not_after: DateTime.to_iso8601(expired_at),
      days_remaining: -19,
      expiry_status: "expired",
      key_algorithm: "RSA",
      key_bits: 1024,
      key_label: "RSA-1024",
      signature_algorithm: "SHA-1-RSA",
      self_signed: true,
      sha256_fingerprint:
        "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"
    }

    %{
      target_id: @synthetic_id,
      host: "expired-rsa1024-demo",
      port: 443,
      synthetic: true,
      status: "ok",
      resolved_ip: "synthetic-offline",
      tls_version: "TLS-1.1",
      cipher_suite: "TLS_RSA_WITH_AES_128_CBC_SHA",
      key_exchange_group: "RSA-1024",
      pqc_hybrid: false,
      nist_quantum_security_level: 0,
      chain_verified: false,
      hostname_verified: false,
      chain_depth: 1,
      verify_error: "cert_expired_selfsigned_synthetic",
      cert: cert,
      latency_ms: 1,
      checked_at: DateTime.to_iso8601(now)
    }
    |> GradeCalculator.evaluate()
  end

  defp maybe_run_pqc_probe(pinned, %{tls_version: "TLS-1.3"}, deadline) do
    rem_ms = remaining_ms(deadline)

    if rem_ms >= 200 do
      case PqcProbe.probe_pinned_ip(pinned.ip, pinned.host, pinned.port, rem_ms) do
        {:ok, data} -> data
        {:error, _} -> nil
      end
    else
      nil
    end
  end

  defp maybe_run_pqc_probe(_pinned, _non_tls13, _deadline), do: nil

  defp perform_pinned_tls_handshake(pinned, deadline) do
    host_chars = String.to_charlist(pinned.host)
    cacerts = load_cacerts()

    verified_opts = [
      verify: :verify_peer,
      cacerts: cacerts,
      depth: 6,
      max_handshake_size: @max_handshake_size,
      reuse_sessions: false,
      versions: [:"tlsv1.3", :"tlsv1.2"],
      server_name_indication: host_chars,
      customize_hostname_check: [
        match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
      ]
    ]

    case connect_ssl_pinned(pinned.ip, pinned.port, deadline, verified_opts) do
      {:ok, sock} ->
        extract_from_socket(sock, pinned.host, true, nil)

      {:error, {:tls_alert, {alert_reason, _desc}}} ->
        # Certificate or chain rejected under strict verify_peer; inspect
        # metadata-only on the exact same pinned IP within the shared deadline.
        inspect_unverified_metadata(pinned, host_chars, deadline, Atom.to_string(alert_reason))

      {:error, reason} ->
        {:error, normalize_error(reason)}
    end
  end

  defp inspect_unverified_metadata(pinned, host_chars, deadline, verify_error) do
    fallback_opts = [
      verify: :verify_none,
      depth: 6,
      max_handshake_size: @max_handshake_size,
      reuse_sessions: false,
      versions: [:"tlsv1.3", :"tlsv1.2", :"tlsv1.1", :tlsv1],
      server_name_indication: host_chars
    ]

    case connect_ssl_pinned(pinned.ip, pinned.port, deadline, fallback_opts) do
      {:ok, sock} ->
        extract_from_socket(sock, pinned.host, false, verify_error)

      {:error, reason} ->
        {:error, normalize_error(reason)}
    end
  end

  defp connect_ssl_pinned(ip, port, deadline, ssl_opts) do
    rem_tcp = remaining_ms(deadline)

    if rem_tcp <= 0 do
      {:error, :timeout}
    else
      case :gen_tcp.connect(ip, port, [:binary, active: false], rem_tcp) do
        {:ok, tcp_sock} ->
          rem_ssl = remaining_ms(deadline)

          if rem_ssl <= 0 do
            :gen_tcp.close(tcp_sock)
            {:error, :timeout}
          else
            case :ssl.connect(tcp_sock, ssl_opts, rem_ssl) do
              {:ok, ssl_sock} ->
                {:ok, ssl_sock}

              {:error, reason} ->
                :gen_tcp.close(tcp_sock)
                {:error, reason}
            end
          end

        {:error, reason} ->
          {:error, reason}
      end
    end
  end

  defp extract_from_socket(sock, host, chain_verified, verify_error) do
    try do
      with {:ok, info} <-
             :ssl.connection_information(sock, [:protocol, :selected_cipher_suite]),
           {:ok, der} <- :ssl.peercert(sock),
           {:ok, cert, otp_cert} <- CertParser.parse_der_with_otp(der) do
        hostname_verified =
          :public_key.pkix_verify_hostname(
            otp_cert,
            [dns_id: String.to_charlist(host)],
            match_fun: :public_key.pkix_verify_hostname_match_fun(:https)
          )

        protocol = format_protocol(Keyword.get(info, :protocol))
        cipher = format_cipher(Keyword.get(info, :selected_cipher_suite))

        {:ok,
         %{
           tls_version: protocol,
           cipher_suite: cipher,
           chain_verified: chain_verified and hostname_verified,
           hostname_verified: hostname_verified,
           chain_depth: if(chain_verified, do: 2, else: 1),
           verify_error:
             cond do
               verify_error != nil -> verify_error
               not hostname_verified -> "hostname_check_failed"
               true -> nil
             end,
           cert: cert
         }}
      else
        {:error, reason} -> {:error, normalize_error(reason)}
      end
    after
      :ssl.close(sock)
    end
  end

  defp resolve_kex_info(%{tls_version: "TLS-1.3"}, %{tls13_negotiated: true} = pqc) do
    {pqc.key_exchange_group, pqc.pqc_hybrid, pqc.nist_quantum_security_level}
  end

  defp resolve_kex_info(%{tls_version: "TLS-1.3"}, _pqc) do
    {"X25519", false, 0}
  end

  defp resolve_kex_info(_tls_data, _pqc) do
    {"ECDHE-classical", false, 0}
  end

  defp remaining_ms(deadline) do
    deadline - System.monotonic_time(:millisecond)
  end

  defp format_protocol(:"tlsv1.3"), do: "TLS-1.3"
  defp format_protocol(:"tlsv1.2"), do: "TLS-1.2"
  defp format_protocol(:"tlsv1.1"), do: "TLS-1.1"
  defp format_protocol(:tlsv1), do: "TLS-1.0"
  defp format_protocol(other), do: PbaTlsWatchtower.sanitize_text(inspect(other), 32)

  defp format_cipher(%{cipher: cipher, prf: prf, key_exchange: :any}) do
    c = cipher |> Atom.to_string() |> String.upcase()
    p = prf |> Atom.to_string() |> String.upcase()
    "TLS_#{c}_#{p}"
  end

  defp format_cipher(%{key_exchange: kex, cipher: cipher, mac: mac}) do
    k = kex |> Atom.to_string() |> String.upcase()
    c = cipher |> Atom.to_string() |> String.upcase()
    m = mac |> Atom.to_string() |> String.upcase()
    "TLS_#{k}_WITH_#{c}_#{m}"
  end

  defp format_cipher(_), do: "UNKNOWN"

  defp load_cacerts do
    try do
      :public_key.cacerts_get()
    rescue
      _ ->
        :public_key.cacerts_load()
        :public_key.cacerts_get()
    end
  end

  defp normalize_error(reason) when is_atom(reason), do: reason
  defp normalize_error({:tls_alert, {reason, _}}), do: reason
  defp normalize_error(_), do: :tls_handshake_failed
end
