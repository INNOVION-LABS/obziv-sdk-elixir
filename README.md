<p align="center">
  <a href="https://obziv.com">
    <img src="https://raw.githubusercontent.com/INNOVION-LABS/obziv-sdk-elixir/main/.github/assets/banner.svg" alt="Obziv Elixir SDK" width="100%" />
  </a>
</p>

<p align="center">
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-elixir/releases"><img src="https://img.shields.io/github/v/release/INNOVION-LABS/obziv-sdk-elixir?style=flat-square&color=D8CBB3&labelColor=1E1E1C" alt="Release" /></a>
  <a href="https://github.com/INNOVION-LABS/obziv-sdk-elixir/actions/workflows/publish.yml"><img src="https://img.shields.io/github/actions/workflow/status/INNOVION-LABS/obziv-sdk-elixir/publish.yml?style=flat-square&label=CI&labelColor=1E1E1C" alt="CI" /></a>
  <a href="https://docs.obziv.com/sdks/elixir"><img src="https://img.shields.io/badge/docs-docs.obziv.com-D8CBB3?style=flat-square&labelColor=1E1E1C" alt="Docs" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-48C78E?style=flat-square&labelColor=1E1E1C" alt="MIT License" /></a>
</p>

Official zero-dependency Elixir & Phoenix SDK for [Obziv](https://obziv.com): Phoenix/Plug request tracing, Ecto/SQL spans, outbound HTTP calls, Oban/OTP background jobs, structured logs, metrics, and local source code context (`+/-5` lines).

## Features

- **Distributed Tracing & W3C `traceparent`**: Automatic end-to-end trace propagation across HTTP servers, outbound requests, and background workers.
- **Exact Source Attribution**: Captures caller `file_path:line_number` and local source context (`+/-5` lines) on database, HTTP, and error spans so issues jump straight to the offending line.
- **Automatic PII & Secret Redaction**: Strips passwords, API keys, bearer tokens, cookies, and sensitive query parameters before leaving your service.
- **Non-Blocking Async Batching**: Bounded in-memory queue with background flushing and graceful shutdown so telemetry never slows down user requests.
- **Zero-Config Production Defaults**: Defaults to `https://ingest.obziv.com` and reads `OBZIV_API_KEY`, `OBZIV_SERVICE_NAME`, and `OBZIV_ENVIRONMENT` from environment variables.

## Prerequisites: Get Your API Key

Before installing, you need an Obziv project API key (`OBZIV_API_KEY`):

1. Create a free account at [obziv.com/register](https://obziv.com/register) (or sign in at [obziv.com/login](https://obziv.com/login)).
2. Create a project inside your workspace.
3. Open **Project -> API Keys & Ingestion** and generate an API key (`obz_live_...`).
4. Set `OBZIV_API_KEY` in your environment before starting your app.

## Installation

```elixir
# mix.exs (Hex.pm)
def deps do
  [
    {:obziv, "~> 0.1.2"}
  ]
end

# Or install directly from GitHub v0.1.2 tag
def deps do
  [
    {:obziv, git: "https://github.com/INNOVION-LABS/obziv-sdk-elixir.git", tag: "v0.1.2"}
  ]
end
```

## Quickstart (Phoenix / Elixir)

```elixir
cfg =
  Obziv.init(
    api_key: System.fetch_env!("OBZIV_API_KEY"),
    service_name: "checkout-phoenix",
    environment: System.get_env("OBZIV_ENVIRONMENT", "production")
  )

# Trace an HTTP request with automatic payload redaction & W3C traceparent
Obziv.trace_http_request(cfg, "GET", "/orders/42", %{"x-forwarded-for" => "203.0.113.10"}, nil, nil, fn ->
  Obziv.trace_db(cfg, "postgresql", "SELECT * FROM orders WHERE id = $1", fn ->
    {:ok, %{id: 42, status: "paid"}}
  end)

  Obziv.trace_external(cfg, "POST", "https://api.stripe.com/v1/charges", fn ->
    {:ok, :charged}
  end)

  {200, %{ok: true}}
end)

# Background job & custom metrics
Obziv.observe_job(cfg, "SyncInvoicesWorker", %{"queue" => "billing"}, fn -> :ok end)
Obziv.record_metric(cfg, "orders.created", 1, "count", "counter")
Obziv.flush(cfg)
```

## Configuration

| Environment Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `OBZIV_API_KEY` | Yes | - | Project API key (`obz_live_...`) from your Obziv dashboard |
| `OBZIV_SERVICE_NAME` | No | App default | Logical service name displayed in Obziv |
| `OBZIV_ENVIRONMENT` | No | `production` | Environment name (`production`, `staging`, `development`) |
| `OBZIV_INGEST_URL` | No | `https://ingest.obziv.com` | Collector endpoint URL |

## Documentation & Support

- Full SDK reference: [docs.obziv.com/sdks/elixir](https://docs.obziv.com/sdks/elixir)
- Issues & feature requests: [GitHub Issues](https://github.com/INNOVION-LABS/obziv-sdk-elixir/issues)
- Security disclosures: `security@obziv.com`

## License

MIT License. See [LICENSE](LICENSE) for details.
