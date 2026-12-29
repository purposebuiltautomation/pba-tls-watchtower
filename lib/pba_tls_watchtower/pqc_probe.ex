defmodule PbaTlsWatchtower.PqcProbe do
  @moduledoc """
  Pure-Elixir RFC 8446 TLS 1.3 key-exchange probe detecting NIST PQC hybrid
  group negotiation (`X25519MLKEM768` 0x11EC, `SecP256r1MLKEM768` 0x11EB,
  `X25519Kyber768Draft00` 0x6399, `MLKEM1024` 0x0202) directly over `:gen_tcp`
  against an already SSRF-verified pinned IP address.

  By listing PQC hybrid groups ahead of classical ECDHE groups in
  `supported_groups` while sending an `X25519` key share, a PQC-capable TLS 1.3
  server responds per RFC 8446 section 4.1.4 with a `HelloRetryRequest` whose
  `key_share` extension explicitly names the selected PQC hybrid group.
  """

  @hrr_magic Base.decode16!(
               "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"
             )
  @max_record_bytes 16_384

  @group_catalog %{
    0x11EC => %{name: "X25519MLKEM768", pqc_hybrid: true, nist_qsl: 3},
    0x11EB => %{name: "SecP256r1MLKEM768", pqc_hybrid: true, nist_qsl: 3},
    0x11ED => %{name: "SecP384r1MLKEM1024", pqc_hybrid: true, nist_qsl: 5},
    0x6399 => %{name: "X25519Kyber768Draft00", pqc_hybrid: true, nist_qsl: 3},
    0x0202 => %{name: "MLKEM1024", pqc_hybrid: true, nist_qsl: 5},
    0x001D => %{name: "X25519", pqc_hybrid: false, nist_qsl: 0},
    0x001E => %{name: "X448", pqc_hybrid: false, nist_qsl: 0},
    0x0017 => %{name: "secp256r1", pqc_hybrid: false, nist_qsl: 0},
    0x0018 => %{name: "secp384r1", pqc_hybrid: false, nist_qsl: 0},
    0x0019 => %{name: "secp521r1", pqc_hybrid: false, nist_qsl: 0}
  }

  @cipher_names %{
    0x1301 => "TLS_AES_128_GCM_SHA256",
    0x1302 => "TLS_AES_256_GCM_SHA384",
    0x1303 => "TLS_CHACHA20_POLY1305_SHA256"
  }

  @spec probe_pinned_ip(:inet.ip_address(), String.t(), pos_integer(), pos_integer()) ::
          {:ok, map()} | {:error, atom()}
  def probe_pinned_ip(ip, sni_host, port, timeout_ms \\ 4_000)
      when is_tuple(ip) and is_binary(sni_host) and is_integer(port) do
    deadline = System.monotonic_time(:millisecond) + timeout_ms

    case :gen_tcp.connect(ip, port, [:binary, active: false], timeout_ms) do
      {:ok, sock} ->
        try do
          client_hello = build_client_hello(sni_host)

          with :ok <- :gen_tcp.send(sock, client_hello),
               {:ok, <<0x16, _rec_ver::16, len::16>>} <- recv_exact(sock, 5, deadline),
               true <- len > 0 and len <= @max_record_bytes,
               {:ok, payload} <- recv_exact(sock, len, deadline),
               {:ok, parsed} <- parse_server_hello(payload) do
            {:ok, parsed}
          else
            false -> {:error, :invalid_record_length}
            {:ok, <<0x15, _::binary>>} -> {:error, :tls_alert_received}
            {:ok, _other} -> {:error, :non_handshake_record}
            {:error, reason} -> {:error, reason}
          end
        after
          :gen_tcp.close(sock)
        end

      {:error, reason} ->
        {:error, reason}
    end
  end

  @doc """
  Builds a minimal RFC 8446 TLS 1.3 ClientHello binary advertising NIST PQC
  hybrid groups first (`X25519MLKEM768`, `SecP256r1MLKEM768`,
  `X25519Kyber768Draft00`) followed by classical ECDHE groups.
  """
  @spec build_client_hello(String.t()) :: binary()
  def build_client_hello(sni_host) when is_binary(sni_host) do
    {x25519_pub, _priv} = :crypto.generate_key(:ecdh, :x25519)

    sni_entry = <<0, byte_size(sni_host)::16, sni_host::binary>>
    sni_list = <<byte_size(sni_entry)::16, sni_entry::binary>>
    ext_sni = <<0x0000::16, byte_size(sni_list)::16, sni_list::binary>>

    # supported_versions: TLS 1.3 (0x0304)
    ext_sv = <<0x002B::16, 3::16, 2, 0x03, 0x04>>

    # supported_groups: PQC hybrids first, then classical ECDHE
    groups =
      <<0x11EC::16, 0x11EB::16, 0x11ED::16, 0x6399::16, 0x001D::16, 0x0017::16, 0x0018::16,
        0x0019::16>>

    ext_sg = <<0x000A::16, byte_size(groups) + 2::16, byte_size(groups)::16, groups::binary>>

    # signature_algorithms
    sigs =
      <<0x0403::16, 0x0503::16, 0x0603::16, 0x0804::16, 0x0805::16, 0x0806::16, 0x0807::16,
        0x0401::16, 0x0501::16, 0x0601::16>>

    ext_sig = <<0x000D::16, byte_size(sigs) + 2::16, byte_size(sigs)::16, sigs::binary>>

    # key_share: valid X25519 public key (triggers HRR when server prefers 0x11EC)
    ks_entry = <<0x001D::16, byte_size(x25519_pub)::16, x25519_pub::binary>>
    ext_ks = <<0x0033::16, byte_size(ks_entry) + 2::16, byte_size(ks_entry)::16, ks_entry::binary>>

    exts = IO.iodata_to_binary([ext_sni, ext_sv, ext_sg, ext_sig, ext_ks])
    ciphers = <<0x1302::16, 0x1301::16, 0x1303::16>>
    random_bytes = :crypto.strong_rand_bytes(32)

    body =
      <<0x03, 0x03, random_bytes::binary, 0, byte_size(ciphers)::16, ciphers::binary, 1, 0,
        byte_size(exts)::16, exts::binary>>

    handshake = <<1, byte_size(body)::24, body::binary>>
    <<0x16, 0x03, 0x01, byte_size(handshake)::16, handshake::binary>>
  end

  @doc """
  Parses a TLS 1.3 ServerHello or HelloRetryRequest handshake payload.
  """
  @spec parse_server_hello(binary()) :: {:ok, map()} | {:error, atom()}
  def parse_server_hello(
        <<2, _hs_len::24, _legacy_ver::16, random_bytes::binary-size(32), sid_len,
          _sid::binary-size(sid_len), cipher_id::16, _comp, ext_len::16,
          exts::binary-size(ext_len), _rest::binary>>
      ) do
    hrr? = random_bytes == @hrr_magic
    parsed_exts = parse_extensions(exts, %{})
    tls13? = Map.get(parsed_exts, :supported_version) == 0x0304

    group_id = Map.get(parsed_exts, :key_share_group)

    group_info =
      case Map.get(@group_catalog, group_id) do
        nil when is_integer(group_id) ->
          hex = "0x" <> String.pad_leading(Integer.to_string(group_id, 16), 4, "0")
          %{name: "group_" <> hex, pqc_hybrid: false, nist_qsl: 0}

        nil ->
          %{name: "unknown", pqc_hybrid: false, nist_qsl: 0}

        info ->
          info
      end

    {:ok,
     %{
       tls13_negotiated: tls13?,
       hello_retry_request: hrr?,
       cipher_suite: Map.get(@cipher_names, cipher_id, "0x" <> Integer.to_string(cipher_id, 16)),
       key_exchange_group: group_info.name,
       key_exchange_code:
         if(is_integer(group_id),
           do: "0x" <> String.pad_leading(Integer.to_string(group_id, 16), 4, "0"),
           else: nil
         ),
       pqc_hybrid: tls13? and group_info.pqc_hybrid,
       nist_quantum_security_level: if(tls13?, do: group_info.nist_qsl, else: 0)
     }}
  end

  def parse_server_hello(_), do: {:error, :malformed_server_hello}

  defp parse_extensions(<<>>, acc), do: acc

  defp parse_extensions(<<0x0033::16, len::16, val::binary-size(len), rest::binary>>, acc)
       when len >= 2 do
    <<group_id::16, _::binary>> = val
    parse_extensions(rest, Map.put(acc, :key_share_group, group_id))
  end

  defp parse_extensions(<<0x002B::16, 2::16, ver::16, rest::binary>>, acc) do
    parse_extensions(rest, Map.put(acc, :supported_version, ver))
  end

  defp parse_extensions(<<_ext_type::16, len::16, _val::binary-size(len), rest::binary>>, acc) do
    parse_extensions(rest, acc)
  end

  defp parse_extensions(_malformed, acc), do: acc

  defp recv_exact(sock, bytes_needed, deadline) do
    recv_loop(sock, bytes_needed, deadline, [])
  end

  defp recv_loop(_sock, 0, _deadline, acc) do
    {:ok, acc |> Enum.reverse() |> IO.iodata_to_binary()}
  end

  defp recv_loop(sock, remaining, deadline, acc) do
    left = deadline - System.monotonic_time(:millisecond)

    if left <= 0 do
      {:error, :timeout}
    else
      case :gen_tcp.recv(sock, remaining, left) do
        {:ok, chunk} ->
          recv_loop(sock, remaining - byte_size(chunk), deadline, [chunk | acc])

        {:error, reason} ->
          {:error, reason}
      end
    end
  end
end
