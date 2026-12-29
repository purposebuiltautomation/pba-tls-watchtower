defmodule PbaTlsWatchtower.AlertFormatter do
  @moduledoc """
  Pure functional metadata-only alert payload generator for `ntfy`, `slack`, and
  `generic_json` webhook sinks.

  Always operates in dry-run preview mode by default (zero outbound HTTP calls)
  and validates any supplied webhook URL against `SsrfGuard.validate_webhook_url/2`.
  Never emits private keys, credentials, or raw secret tokens.
  """

  alias PbaTlsWatchtower
  alias PbaTlsWatchtower.SsrfGuard

  @valid_formats ["ntfy", "slack", "json"]

  @spec format_preview(map(), String.t(), String.t() | nil, keyword()) ::
          {:ok, map()} | {:error, atom()}
  def format_preview(observation, format, webhook_url \\ nil, opts \\ [])
      when is_map(observation) and is_binary(format) do
    normalized_format = String.downcase(String.trim(format))

    with :ok <- validate_format(normalized_format),
         {:ok, validated_url} <- validate_optional_webhook(webhook_url, opts) do
      payload = build_payload(observation, normalized_format)

      {:ok,
       %{
         dry_run: true,
         outbound_sent: false,
         format: normalized_format,
         webhook_url: validated_url,
         target_id: observation.target_id,
         payload: payload,
         payload_sha256: PbaTlsWatchtower.sha256_canonical(payload)
       }}
    end
  end

  defp validate_format(fmt) when fmt in @valid_formats, do: :ok
  defp validate_format(_), do: {:error, :unsupported_alert_format}

  defp validate_optional_webhook(nil, _opts), do: {:ok, nil}
  defp validate_optional_webhook("", _opts), do: {:ok, nil}

  defp validate_optional_webhook(url, opts) when is_binary(url) do
    SsrfGuard.validate_webhook_url(url, opts)
  end

  defp validate_optional_webhook(_non_string, _opts), do: {:error, :invalid_webhook_url}

  defp build_payload(obs, "ntfy") do
    cert = Map.get(obs, :cert, %{})
    days = Map.get(cert, :days_remaining, 0)
    grade = Map.get(obs, :grade, "F")

    priority =
      cond do
        grade == "F" or days <= 0 -> 5
        grade == "D" or days <= 14 -> 4
        grade == "C" or days <= 30 -> 3
        true -> 2
      end

    tags =
      cond do
        days <= 0 -> ["rotating_light", "tls", "expired"]
        days <= 14 -> ["warning", "tls", "expiry"]
        not Map.get(obs, :pqc_hybrid, false) -> ["shield", "tls", "pqc"]
        true -> ["white_check_mark", "tls", "pqc"]
      end

    %{
      title: "[PBA TLS Watchtower] #{obs.target_id} Grade #{grade}",
      priority: priority,
      tags: tags,
      message: summary_line(obs)
    }
  end

  defp build_payload(obs, "slack") do
    cert = Map.get(obs, :cert, %{})
    grade = Map.get(obs, :grade, "F")

    %{
      text: "[PBA TLS Watchtower] #{obs.target_id} | Grade #{grade} | #{summary_line(obs)}",
      blocks: [
        %{
          type: "header",
          text: %{
            type: "plain_text",
            text: "TLS Watchtower: #{obs.target_id} (Grade #{grade})"
          }
        },
        %{
          type: "section",
          fields: [
            %{type: "mrkdwn", text: "*Protocol:* `#{Map.get(obs, :tls_version, "unknown")}`"},
            %{type: "mrkdwn", text: "*Key Exchange:* `#{Map.get(obs, :key_exchange_group, "unknown")}`"},
            %{type: "mrkdwn", text: "*Cert Key:* `#{Map.get(cert, :key_label, "unknown")}`"},
            %{type: "mrkdwn", text: "*Days Remaining:* `#{Map.get(cert, :days_remaining, "n/a")}`"}
          ]
        },
        %{
          type: "context",
          elements: [
            %{
              type: "mrkdwn",
              text: "Receipt SHA-256: `#{Map.get(obs, :observation_receipt_sha256, "n/a")}` | Metadata-only alert"
            }
          ]
        }
      ]
    }
  end

  defp build_payload(obs, "json") do
    cert = Map.get(obs, :cert, %{})

    %{
      schema: "TlsWatchtowerAlert.v1",
      source: "pba-tls-watchtower",
      version: PbaTlsWatchtower.version(),
      target_id: obs.target_id,
      synthetic: Map.get(obs, :synthetic, false),
      grade: Map.get(obs, :grade, "F"),
      score: Map.get(obs, :score, 0),
      cnsa20_status: Map.get(obs, :cnsa20_status, "unknown"),
      tls_version: Map.get(obs, :tls_version, "unknown"),
      cipher_suite: Map.get(obs, :cipher_suite, "unknown"),
      key_exchange_group: Map.get(obs, :key_exchange_group, "unknown"),
      pqc_hybrid: Map.get(obs, :pqc_hybrid, false),
      cert_subject_cn: Map.get(cert, :subject_cn, "unknown"),
      cert_key_label: Map.get(cert, :key_label, "unknown"),
      cert_signature_algorithm: Map.get(cert, :signature_algorithm, "unknown"),
      cert_not_after: Map.get(cert, :not_after, "unknown"),
      days_remaining: Map.get(cert, :days_remaining, 0),
      expiry_status: Map.get(cert, :expiry_status, "unknown"),
      observation_receipt_sha256: Map.get(obs, :observation_receipt_sha256, ""),
      checked_at: Map.get(obs, :checked_at, "")
    }
  end

  defp summary_line(obs) do
    cert = Map.get(obs, :cert, %{})
    days = Map.get(cert, :days_remaining, 0)

    expiry_phrase =
      if days <= 0 do
        "EXPIRED #{abs(days)}d ago"
      else
        "#{days}d remaining"
      end

    "#{Map.get(obs, :tls_version, "unknown")} / #{Map.get(obs, :key_exchange_group, "unknown")} | " <>
      "Cert #{Map.get(cert, :key_label, "unknown")} (#{Map.get(cert, :signature_algorithm, "unknown")}) #{expiry_phrase} | " <>
      "Receipt #{String.slice(Map.get(obs, :observation_receipt_sha256, ""), 0, 16)}"
  end
end
