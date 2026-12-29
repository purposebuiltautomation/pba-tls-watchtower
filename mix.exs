defmodule PbaTlsWatchtower.MixProject do
  use Mix.Project

  @version "0.1.0"

  def project do
    [
      app: :pba_tls_watchtower,
      version: @version,
      elixir: "~> 1.18",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      releases: [
        pba_tls_watchtower: [
          include_executables_for: [:unix],
          applications: [runtime_tools: :permanent, ssl: :permanent, public_key: :permanent]
        ]
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :crypto, :public_key, :ssl],
      mod: {PbaTlsWatchtower.Application, []}
    ]
  end

  # Zero external Hex dependencies: 100% pure Elixir 1.18 + Erlang/OTP 27 stdlib.
  defp deps do
    []
  end
end
