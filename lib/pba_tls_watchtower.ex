defmodule PbaTlsWatchtower do
  @moduledoc """
  Zero-credential Elixir/OTP Edge & TLS Expiry Watchtower.

  Monitors public TLS endpoints under isolated OTP supervision, inspects real
  TLS protocol versions, X.509 certificate chains, and NIST PQC hybrid key
  exchange readiness (X25519MLKEM768), exports CycloneDX 1.6 CBOM JSON, and
  demonstrates live BEAM/OTP fault isolation without external Hex dependencies.
  """

  @version "0.1.0"
  @synthetic_target_id "synthetic://expired-rsa1024-demo"

  @spec version() :: String.t()
  def version, do: @version

  @spec synthetic_target_id() :: String.t()
  def synthetic_target_id, do: @synthetic_target_id

  @doc """
  Encodes any map/list structure into deterministic canonical JSON with
  lexicographically sorted object keys for reproducible SHA-256 receipts.
  """
  @spec canonical_json(term()) :: String.t()
  def canonical_json(value), do: encode_canonical(value)

  @doc """
  Computes lowercase hex SHA-256 over canonical sorted-key JSON.
  """
  @spec sha256_canonical(term()) :: String.t()
  def sha256_canonical(value) do
    :crypto.hash(:sha256, canonical_json(value))
    |> Base.encode16(case: :lower)
  end

  @doc """
  Scrubs invalid UTF-8 bytes, ANSI escape sequences, and ASCII control
  characters from untrusted network strings (X.509 subject CN, SANs, issuer,
  error messages). Guarantees valid UTF-8 output safe for `JSON.encode!/1`.
  """
  @spec sanitize_text(term(), pos_integer()) :: String.t()
  def sanitize_text(nil, _max_len), do: ""

  def sanitize_text(input, max_len) when is_integer(max_len) and max_len > 0 do
    input
    |> coerce_to_binary()
    |> scrub_invalid_utf8()
    |> String.replace(~r/\x1B\[[0-9;?]*[ -\/]*[@-~]/, "")
    |> String.replace(~r/[\x00-\x1F\x7F]/, "")
    |> String.trim()
    |> String.slice(0, max_len)
  end

  defp coerce_to_binary(bin) when is_binary(bin), do: bin

  defp coerce_to_binary(list) when is_list(list) do
    case :unicode.characters_to_binary(list) do
      bin when is_binary(bin) ->
        bin

      {:incomplete, good, _rest} ->
        good

      {:error, good, rest} ->
        good <> scrub_charlist(rest)
    end
  end

  defp coerce_to_binary(other), do: to_string(other)

  defp scrub_charlist(list) when is_list(list) do
    list
    |> Enum.filter(&(is_integer(&1) and &1 >= 0x20 and &1 <= 0x10FFFF and not (&1 in 0xD800..0xDFFF)))
    |> List.to_string()
  rescue
    _ -> ""
  end

  defp scrub_charlist(_), do: ""

  defp scrub_invalid_utf8(bin) when is_binary(bin) do
    if String.valid?(bin) do
      bin
    else
      scrub_utf8_loop(bin, [])
    end
  end

  defp scrub_utf8_loop(<<>>, acc) do
    acc |> Enum.reverse() |> IO.iodata_to_binary()
  end

  defp scrub_utf8_loop(<<cp::utf8, rest::binary>>, acc) do
    scrub_utf8_loop(rest, [<<cp::utf8>> | acc])
  end

  defp scrub_utf8_loop(<<_bad_byte, rest::binary>>, acc) do
    scrub_utf8_loop(rest, acc)
  end

  defp encode_canonical(map) when is_map(map) do
    entries =
      map
      |> Enum.map(fn {k, v} -> {to_string(k), v} end)
      |> Enum.sort_by(fn {k, _} -> k end)
      |> Enum.map(fn {k, v} -> JSON.encode!(k) <> ":" <> encode_canonical(v) end)

    "{" <> Enum.join(entries, ",") <> "}"
  end

  defp encode_canonical(list) when is_list(list) do
    "[" <> Enum.map_join(list, ",", &encode_canonical/1) <> "]"
  end

  defp encode_canonical(val) when is_atom(val) and not is_nil(val) and not is_boolean(val) do
    JSON.encode!(Atom.to_string(val))
  end

  defp encode_canonical(val) do
    JSON.encode!(val)
  end
end
