defmodule PbaTlsWatchtower.HttpParser do
  @moduledoc """
  Pure, strictly bounded HTTP/1.1 request parser and security validator.

  Enforces hard ceilings on header bytes (`<= 8 KiB`), header count (`<= 40`),
  body bytes (`<= 32 KiB`), rejects `Transfer-Encoding`, duplicate singleton
  headers, non-numeric `Content-Length`, bare CR/LF/NUL bytes, malformed header
  names, path traversal, and enforces strict `Origin` / `PBA_ALLOWED_ORIGINS` /
  `Host` / `Sec-Fetch-Site` / exact `application/json` validation on `POST`.
  """

  @max_header_bytes 8_192
  @max_headers 40
  @max_body_bytes 32_768
  @allowed_methods MapSet.new(["GET", "HEAD", "POST"])

  @singleton_headers MapSet.new([
                       "host",
                       "origin",
                       "sec-fetch-site",
                       "content-type",
                       "x-real-ip",
                       "cf-connecting-ip",
                       "content-length"
                     ])

  @type parsed_request :: %{
          method: String.t(),
          raw_target: String.t(),
          path: String.t(),
          query: map(),
          version: String.t(),
          headers: %{optional(String.t()) => String.t()},
          body: binary()
        }

  @spec max_header_bytes() :: pos_integer()
  def max_header_bytes, do: @max_header_bytes

  @spec max_body_bytes() :: pos_integer()
  def max_body_bytes, do: @max_body_bytes

  @doc """
  Parses raw HTTP/1.1 request headers (the bytes before `\\r\\n\\r\\n`).
  Returns `{:ok, head_map, content_length}` or `{:error, status_code, error_code}`.
  """
  @spec parse_head(binary()) ::
          {:ok, map(), non_neg_integer()} | {:error, pos_integer(), String.t()}
  def parse_head(header_block) when is_binary(header_block) do
    if byte_size(header_block) > @max_header_bytes do
      {:error, 431, "request_header_fields_too_large"}
    else
      lines = String.split(header_block, "\r\n")

      case lines do
        [request_line | header_lines] ->
          with :ok <- reject_bare_ctl(request_line),
               {:ok, method, raw_target, version} <- parse_request_line(request_line),
               {:ok, path, query} <- parse_and_validate_target(raw_target),
               {:ok, headers, content_length} <- parse_headers(header_lines),
               :ok <- validate_host_header(version, headers) do
            {:ok,
             %{
               method: method,
               raw_target: raw_target,
               path: path,
               query: query,
               version: version,
               headers: headers
             }, content_length}
          end

        _ ->
          {:error, 400, "malformed_request"}
      end
    end
  end

  @doc """
  Validates CSRF / `Origin` / `PBA_ALLOWED_ORIGINS` / `Host` / `Sec-Fetch-Site`
  and exact `application/json` media type for `POST` requests.
  """
  @spec validate_post_security(map(), [String.t()]) :: :ok | {:error, pos_integer(), String.t()}
  def validate_post_security(%{headers: headers}, allowed_origins \\ []) do
    raw_ct = Map.get(headers, "content-type", "")
    origin = Map.get(headers, "origin")
    host = Map.get(headers, "host", "") |> String.downcase() |> String.trim()
    sec_fetch_site = Map.get(headers, "sec-fetch-site")

    cond do
      not exact_json_media_type?(raw_ct) ->
        {:error, 415, "json_content_type_required"}

      is_binary(sec_fetch_site) and
          String.downcase(String.trim(sec_fetch_site)) not in ["same-origin", "none"] ->
        {:error, 403, "cross_site_request_blocked"}

      is_binary(origin) and not origin_allowed?(origin, host, allowed_origins) ->
        {:error, 403, "origin_not_allowed"}

      true ->
        :ok
    end
  end

  @doc """
  Strips an optional configured base path (e.g. `"/tls-watchtower"`) from a
  normalized request path.
  """
  @spec strip_base_path(String.t(), String.t()) :: {:ok, String.t()}
  def strip_base_path(path, ""), do: {:ok, path}

  def strip_base_path(path, base_path) when is_binary(path) and is_binary(base_path) do
    cond do
      path == base_path ->
        {:ok, "/"}

      String.starts_with?(path, base_path <> "/") ->
        {:ok, String.replace_prefix(path, base_path, "")}

      true ->
        {:ok, path}
    end
  end

  defp reject_bare_ctl(line) do
    if String.contains?(line, ["\r", "\n", "\0"]) do
      {:error, 400, "invalid_header_characters"}
    else
      :ok
    end
  end

  defp parse_request_line(line) do
    case String.split(line, " ") do
      [method, target, version] when version in ["HTTP/1.1", "HTTP/1.0"] ->
        if MapSet.member?(@allowed_methods, method) do
          {:ok, method, target, version}
        else
          {:error, 405, "method_not_allowed"}
        end

      _ ->
        {:error, 400, "malformed_request_line"}
    end
  end

  defp parse_and_validate_target(raw_target) do
    cond do
      raw_target == "" or byte_size(raw_target) > 2_048 ->
        {:error, 414, "uri_too_long"}

      not String.starts_with?(raw_target, "/") ->
        {:error, 400, "relative_origin_path_required"}

      String.contains?(raw_target, ["\0", "\\", "\r", "\n"]) ->
        {:error, 400, "invalid_path_characters"}

      true ->
        {raw_path, raw_query} =
          case String.split(raw_target, "?", parts: 2) do
            [p, q] -> {p, q}
            [p] -> {p, ""}
          end

        decoded_lower =
          raw_path
          |> URI.decode()
          |> String.downcase()

        raw_lower = String.downcase(raw_path)

        if String.contains?(raw_lower, ["..", "%2e", "%2f", "%5c", "\\", "\0"]) or
             String.contains?(decoded_lower, ["..", "\\", "\0"]) do
          {:error, 404, "path_traversal_rejected"}
        else
          query_map =
            if raw_query == "" do
              %{}
            else
              URI.decode_query(raw_query)
            end

          {:ok, raw_path, query_map}
        end
    end
  rescue
    _ -> {:error, 400, "malformed_uri"}
  end

  defp parse_headers(lines) do
    non_empty = Enum.reject(lines, &(&1 == ""))

    if length(non_empty) > @max_headers do
      {:error, 431, "too_many_headers"}
    else
      Enum.reduce_while(non_empty, {:ok, %{}, nil}, fn line, {:ok, acc, cl} ->
        if String.contains?(line, ["\r", "\n", "\0"]) do
          {:halt, {:error, 400, "invalid_header_characters"}}
        else
          parse_single_header(line, acc, cl)
        end
      end)
      |> case do
        {:ok, headers, nil} -> {:ok, headers, 0}
        {:ok, headers, cl} -> {:ok, headers, cl}
        {:error, code, msg} -> {:error, code, msg}
      end
    end
  end

  defp parse_single_header(line, acc, cl) do
    case String.split(line, ":", parts: 2) do
      [raw_name, raw_val] ->
        # Strict RFC 9110: zero whitespace before colon; no trimming raw_name.
        if raw_name == "" or not Regex.match?(~r/^[A-Za-z0-9-]+$/, raw_name) do
          {:halt, {:error, 400, "malformed_header_name"}}
        else
          name = String.downcase(raw_name)
          val = String.trim(raw_val)

          cond do
            name == "transfer-encoding" ->
              {:halt, {:error, 400, "transfer_encoding_not_supported"}}

            name == "content-length" ->
              parse_content_length(val, cl, acc)

            MapSet.member?(@singleton_headers, name) and Map.has_key?(acc, name) ->
              {:halt, {:error, 400, "duplicate_singleton_header"}}

            name == "x-forwarded-for" and Map.has_key?(acc, name) ->
              {:cont, {:ok, Map.put(acc, name, acc[name] <> ", " <> val), cl}}

            true ->
              {:cont, {:ok, Map.put(acc, name, val), cl}}
          end
        end

      _ ->
        {:halt, {:error, 400, "malformed_header_line"}}
    end
  end

  defp parse_content_length(_val, existing, _acc) when not is_nil(existing) do
    {:halt, {:error, 400, "duplicate_content_length"}}
  end

  defp parse_content_length(val, nil, acc) do
    if Regex.match?(~r/^[0-9]+$/, val) do
      case Integer.parse(val) do
        {n, ""} when n >= 0 and n <= @max_body_bytes ->
          {:cont, {:ok, Map.put(acc, "content-length", val), n}}

        {n, ""} when n > @max_body_bytes ->
          {:halt, {:error, 413, "payload_too_large"}}

        _ ->
          {:halt, {:error, 400, "invalid_content_length"}}
      end
    else
      {:halt, {:error, 400, "invalid_content_length"}}
    end
  end

  defp validate_host_header("HTTP/1.1", headers) do
    case Map.get(headers, "host") do
      h when is_binary(h) and h != "" -> :ok
      _ -> {:error, 400, "host_header_required"}
    end
  end

  defp validate_host_header(_ver, _headers), do: :ok

  defp exact_json_media_type?(raw_ct) when is_binary(raw_ct) do
    raw_ct
    |> String.split(";", parts: 2)
    |> hd()
    |> String.trim()
    |> String.downcase() == "application/json"
  end

  defp exact_json_media_type?(_), do: false

  defp origin_allowed?(origin, host, allowed_origins) do
    with {:ok, canonical_origin, origin_host_port, scheme} <- parse_strict_origin(origin) do
      if is_list(allowed_origins) and allowed_origins != [] do
        # When explicit allowlist is configured, allow ONLY listed origins (zero Host fallback).
        Enum.any?(allowed_origins, fn allowed ->
          case parse_strict_origin(allowed) do
            {:ok, allowed_canonical, _, _} -> allowed_canonical == canonical_origin
            :error -> false
          end
        end)
      else
        host != "" and origin_host_port == normalize_host_for_scheme(host, scheme)
      end
    else
      :error -> false
    end
  end

  defp parse_strict_origin(raw) when is_binary(raw) do
    trimmed = String.trim(raw)

    cond do
      trimmed == "" or String.downcase(trimmed) == "null" ->
        :error

      String.contains?(trimmed, ["\r", "\n", "\0", " ", "\t"]) ->
        :error

      true ->
        uri = URI.parse(trimmed)
        scheme = if is_binary(uri.scheme), do: String.downcase(uri.scheme), else: nil
        host = if is_binary(uri.host), do: String.downcase(uri.host), else: nil

        valid_origin? =
          scheme in ["http", "https"] and
            is_binary(host) and host != "" and
            is_nil(uri.userinfo) and
            not (is_binary(uri.authority) and String.contains?(uri.authority, "@")) and
            uri.path in [nil, ""] and
            is_nil(uri.query) and
            is_nil(uri.fragment)

        if valid_origin? do
          host_port =
            case {scheme, uri.port} do
              {"http", 80} -> host
              {"https", 443} -> host
              {_, nil} -> host
              {_, p} -> "#{host}:#{p}"
            end

          {:ok, "#{scheme}://#{host_port}", host_port, scheme}
        else
          :error
        end
    end
  end

  defp parse_strict_origin(_), do: :error

  defp normalize_host_for_scheme(host, "http") do
    String.replace_suffix(host, ":80", "")
  end

  defp normalize_host_for_scheme(host, "https") do
    String.replace_suffix(host, ":443", "")
  end

  defp normalize_host_for_scheme(host, _), do: host
end
