defmodule Obziv.MixProject do
  use Mix.Project

  def project do
    [
      app: :obziv,
      version: "0.1.1",
      elixir: "~> 1.15",
      description: "Official zero-dependency Elixir & Phoenix SDK for Obziv observability and distributed tracing",
      package: [
        licenses: ["MIT"],
        maintainers: ["Obziv <dev@obziv.com>"],
        links: %{
          "GitHub" => "https://github.com/INNOVION-LABS/obziv-sdk-elixir",
          "Documentation" => "https://docs.obziv.com/sdks/elixir"
        }
      ],
      deps: deps(),
      docs: [
        main: "readme",
        extras: ["README.md", "LICENSE"]
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :inets, :ssl, :public_key]
    ]
  end

  defp deps do
    [
      {:ex_doc, "~> 0.34", only: :dev, runtime: false}
    ]
  end
end
