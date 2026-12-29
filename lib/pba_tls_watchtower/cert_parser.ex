defmodule PbaTlsWatchtower.CertParser do
  @moduledoc """
  Parses DER-encoded X.509 certificates using Erlang/OTP `:public_key` without
  external dependencies. Enforces a hard `<= 24 KiB` DER ceiling before ASN.1
  decoding and extracts sanitized UTF-8 metadata only (zero private keys).
  """

  alias PbaTlsWatchtower

  @max_der_bytes 24_576
  @max_sans 32
  @max_str_len 256

  # Standard X.509 OIDs
  @oid_cn {2, 5, 4, 3}
  @oid_org {2, 5, 4, 10}
  @oid_country {2, 5, 4, 6}
  @oid_san {2, 5, 29, 17}

  @oid_rsa_encryption {1, 2, 840, 113_549, 1, 1, 1}
  @oid_ec_public_key {1, 2, 840, 10_045, 2, 1}
  @oid_ed25519 {1, 3, 101, 112}
  @oid_ed448 {1, 3, 101, 113}

  @curve_names %{
    {1, 2, 840, 10_045, 3, 1, 7} => {"ECDSA", 256, "P-256"},
    {1, 3, 132, 0, 34} => {"ECDSA", 384, "P-384"},
    {1, 3, 132, 0, 35} => {"ECDSA", 521, "P-521"},
    {1, 3, 132, 0, 10} => {"ECDSA", 256, "secp256k1"}
  }

  @sig_alg_names %{
    {1, 2, 840, 113_549, 1, 1, 4} => "MD5-RSA",
    {1, 2, 840, 113_549, 1, 1, 5} => "SHA-1-RSA",
    {1, 2, 840, 113_549, 1, 1, 10} => "RSASSA-PSS",
    {1, 2, 840, 113_549, 1, 1, 11} => "SHA-256-RSA",
    {1, 2, 840, 113_549, 1, 1, 12} => "SHA-384-RSA",
    {1, 2, 840, 113_549, 1, 1, 13} => "SHA-512-RSA",
    {1, 2, 840, 10_045, 4, 1} => "SHA-1-ECDSA",
    {1, 2, 840, 10_045, 4, 3, 2} => "SHA-256-ECDSA",
    {1, 2, 840, 10_045, 4, 3, 3} => "SHA-384-ECDSA",
    {1, 2, 840, 10_045, 4, 3, 4} => "SHA-512-ECDSA",
    {1, 3, 101, 112} => "Ed25519",
    {1, 3, 101, 113} => "Ed448"
  }

  @spec max_der_bytes() :: pos_integer()
  def max_der_bytes, do: @max_der_bytes

  @spec parse_der(binary(), DateTime.t()) :: {:ok, map()} | {:error, atom()}
  def parse_der(der, now \\ DateTime.utc_now()) when is_binary(der) do
    case parse_der_with_otp(der, now) do
      {:ok, parsed, _otp_cert} -> {:ok, parsed}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Decodes DER X.509 certificate ONCE (after enforcing `<= 24 KiB` size cap)
  and returns `{:ok, parsed_metadata, otp_cert}` so callers can perform
  `:public_key.pkix_verify_hostname/3` without decoding ASN.1 twice.
  """
  @spec parse_der_with_otp(binary(), DateTime.t()) :: {:ok, map(), tuple()} | {:error, atom()}
  def parse_der_with_otp(der, now \\ DateTime.utc_now()) when is_binary(der) do
    if byte_size(der) > @max_der_bytes do
      {:error, :cert_too_large}
    else
      try do
        otp_cert = :public_key.pkix_decode_cert(der, :otp)
        {:ok, parse_otp_cert(otp_cert, der, now), otp_cert}
      rescue
        _ -> {:error, :cert_decode_failed}
      end
    end
  end

  @spec parse_otp_cert(tuple(), binary(), DateTime.t()) :: map()
  def parse_otp_cert(
        {:OTPCertificate, tbs, {:SignatureAlgorithm, outer_sig_oid, _}, _sig_bits},
        der,
        now
      ) do
    {:OTPTBSCertificate, _ver, serial, {:SignatureAlgorithm, tbs_sig_oid, _}, issuer_rdn,
     {:Validity, not_before_raw, not_after_raw}, subject_rdn, spki, _i_uid, _s_uid, extensions} =
      tbs

    subject_cn = extract_rdn_attr(subject_rdn, @oid_cn) || "unknown"
    subject_dn = format_rdn(subject_rdn)
    issuer_cn = extract_rdn_attr(issuer_rdn, @oid_cn) || extract_rdn_attr(issuer_rdn, @oid_org) || "unknown"
    issuer_dn = format_rdn(issuer_rdn)

    not_before_dt = parse_asn1_time(not_before_raw)
    not_after_dt = parse_asn1_time(not_after_raw)
    days_remaining = compute_days_remaining(not_after_dt, now)

    {key_alg, key_bits, key_label} = extract_public_key_info(spki)
    sig_alg = Map.get(@sig_alg_names, tbs_sig_oid) || Map.get(@sig_alg_names, outer_sig_oid) || format_oid(tbs_sig_oid)
    sans = extract_sans(extensions)
    fingerprint = :crypto.hash(:sha256, der) |> Base.encode16(case: :lower)

    %{
      subject_cn: subject_cn,
      subject_dn: subject_dn,
      issuer_cn: issuer_cn,
      issuer_dn: issuer_dn,
      serial_hex: Integer.to_string(serial, 16) |> String.downcase(),
      sans: sans,
      not_before: DateTime.to_iso8601(not_before_dt),
      not_after: DateTime.to_iso8601(not_after_dt),
      days_remaining: days_remaining,
      expiry_status: classify_expiry(days_remaining),
      key_algorithm: key_alg,
      key_bits: key_bits,
      key_label: key_label,
      signature_algorithm: sig_alg,
      self_signed: subject_dn != "" and subject_dn == issuer_dn,
      sha256_fingerprint: fingerprint
    }
  end

  @spec classify_expiry(integer()) :: String.t()
  def classify_expiry(days) when days <= 0, do: "expired"
  def classify_expiry(days) when days <= 14, do: "critical"
  def classify_expiry(days) when days <= 30, do: "warning"
  def classify_expiry(_days), do: "ok"

  defp compute_days_remaining(not_after_dt, now) do
    diff_seconds = DateTime.diff(not_after_dt, now, :second)
    div(diff_seconds, 86_400)
  end

  defp extract_public_key_info(
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @oid_rsa_encryption, _params},
          {:RSAPublicKey, modulus, _exp}}
       ) do
    bits = modulus_bit_size(modulus)
    {"RSA", bits, "RSA-#{bits}"}
  end

  defp extract_public_key_info(
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @oid_ec_public_key, {:namedCurve, curve_oid}},
          _point}
       ) do
    case Map.get(@curve_names, curve_oid) do
      {alg, bits, curve} -> {alg, bits, "#{alg}-#{curve}"}
      nil -> {"ECDSA", 0, "ECDSA-unknown"}
    end
  end

  defp extract_public_key_info(
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @oid_ed25519, _}, _}
       ) do
    {"Ed25519", 256, "Ed25519"}
  end

  defp extract_public_key_info(
         {:OTPSubjectPublicKeyInfo, {:PublicKeyAlgorithm, @oid_ed448, _}, _}
       ) do
    {"Ed448", 448, "Ed448"}
  end

  defp extract_public_key_info(_) do
    {"UNKNOWN", 0, "UNKNOWN"}
  end

  defp modulus_bit_size(modulus) when is_integer(modulus) and modulus > 0 do
    bin = :binary.encode_unsigned(modulus)
    <<first, _rest::binary>> = bin
    leading_zeros = count_leading_zeros(first)
    byte_size(bin) * 8 - leading_zeros
  end

  defp modulus_bit_size(_), do: 0

  defp count_leading_zeros(byte) do
    cond do
      byte >= 128 -> 0
      byte >= 64 -> 1
      byte >= 32 -> 2
      byte >= 16 -> 3
      byte >= 8 -> 4
      byte >= 4 -> 5
      byte >= 2 -> 6
      byte >= 1 -> 7
      true -> 8
    end
  end

  defp extract_sans(:asn1_NOVALUE), do: []

  defp extract_sans(extensions) when is_list(extensions) do
    extensions
    |> Enum.find_value([], fn
      {:Extension, @oid_san, _crit, values} when is_list(values) ->
        values
        |> Enum.flat_map(fn
          {:dNSName, chars} -> [PbaTlsWatchtower.sanitize_text(chars, @max_str_len)]
          _ -> []
        end)
        |> Enum.reject(&(&1 == ""))
        |> Enum.uniq()
        |> Enum.take(@max_sans)

      _ ->
        nil
    end)
  end

  defp extract_sans(_), do: []

  defp extract_rdn_attr({:rdnSequence, sets}, target_oid) when is_list(sets) do
    sets
    |> List.flatten()
    |> Enum.find_value(fn
      {:AttributeTypeAndValue, ^target_oid, val} -> decode_attr_val(val)
      _ -> nil
    end)
  end

  defp extract_rdn_attr(_, _), do: nil

  defp format_rdn({:rdnSequence, sets}) when is_list(sets) do
    sets
    |> List.flatten()
    |> Enum.flat_map(fn
      {:AttributeTypeAndValue, @oid_cn, val} -> ["CN=" <> decode_attr_val(val)]
      {:AttributeTypeAndValue, @oid_org, val} -> ["O=" <> decode_attr_val(val)]
      {:AttributeTypeAndValue, @oid_country, val} -> ["C=" <> decode_attr_val(val)]
      _ -> []
    end)
    |> Enum.join(", ")
    |> PbaTlsWatchtower.sanitize_text(@max_str_len)
  end

  defp format_rdn(_), do: ""

  defp decode_attr_val({_tag, val}), do: decode_attr_val(val)

  defp decode_attr_val(val) when is_list(val) do
    PbaTlsWatchtower.sanitize_text(val, @max_str_len)
  end

  defp decode_attr_val(val) when is_binary(val) do
    PbaTlsWatchtower.sanitize_text(val, @max_str_len)
  end

  defp decode_attr_val(val), do: PbaTlsWatchtower.sanitize_text(inspect(val), @max_str_len)

  defp parse_asn1_time({:utcTime, chars}) do
    str = List.to_string(chars)

    case Regex.run(~r/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/, str) do
      [_, yy, mm, dd, hh, mi, ss] ->
        y = String.to_integer(yy)
        year = if y >= 50, do: 1900 + y, else: 2000 + y
        build_utc_datetime(year, mm, dd, hh, mi, ss)

      _ ->
        ~U[1970-01-01 00:00:00Z]
    end
  end

  defp parse_asn1_time({:generalTime, chars}) do
    str = List.to_string(chars)

    case Regex.run(~r/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z$/, str) do
      [_, yyyy, mm, dd, hh, mi, ss] ->
        build_utc_datetime(String.to_integer(yyyy), mm, dd, hh, mi, ss)

      _ ->
        ~U[1970-01-01 00:00:00Z]
    end
  end

  defp parse_asn1_time(_), do: ~U[1970-01-01 00:00:00Z]

  defp build_utc_datetime(year, mm, dd, hh, mi, ss) do
    with {:ok, naive} <-
           NaiveDateTime.new(
             year,
             String.to_integer(mm),
             String.to_integer(dd),
             String.to_integer(hh),
             String.to_integer(mi),
             String.to_integer(ss)
           ),
         {:ok, dt} <- DateTime.from_naive(naive, "Etc/UTC") do
      dt
    else
      _ -> ~U[1970-01-01 00:00:00Z]
    end
  end

  defp format_oid(oid) when is_tuple(oid) do
    "OID:" <> (oid |> Tuple.to_list() |> Enum.join("."))
  end
end
