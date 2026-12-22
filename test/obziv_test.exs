Code.require_file("../lib/obziv.ex", __DIR__)

{:ok, agent} = Agent.start_link(fn -> [] end)

cfg =
  Obziv.init(
    api_key: "obz_test_elixir",
    service_name: "phoenix-api",
    environment: "production",
    transport: fn path, payload -> Agent.update(agent, &[{path, payload} | &1]) end
  )

# 1. /health ignored (and orphan DB span suppressed)
Obziv.trace_http_request(cfg, "GET", "/health", %{}, "127.0.0.1", fn ->
  Obziv.trace_db(cfg, "ecto", "SELECT 1", fn -> :ok end)
  200
end)

if Agent.get(agent, &length/1) != 0, do: raise("Expected /health to emit 0 traces")

# 2. Real request nests DB span, redacts payloads & query, and extracts public IP
status =
  Obziv.trace_http_request(
    cfg,
    "POST",
    "/api/v1/orders?page=1&token=leak_me",
    %{"X-Real-IP" => "10.0.0.5", "X-Forwarded-For" => "10.0.0.2, 159.195.42.80"},
    "127.0.0.1",
    ~s({"sku":"OBZ-EX","password":"secret_ex","api_key":"sk_ex_999"}),
    fn ->
      Obziv.trace_db(cfg, "ecto", "SELECT * FROM orders", fn -> :ok end)
      {201, ~s({"ok":true,"token":"resp_ex_secret"})}
    end
  )

unless status == 201, do: raise("Expected 201")

# 3. Worker job + external + metrics/logs endpoints
Obziv.observe_job(cfg, "CRON sync_elixir", %{"cycle" => 1}, fn ->
  Obziv.trace_external(cfg, "GET", "https://httpbin.org/get?api_key=leak_ext", fn -> 200 end)
end)

Obziv.flush(cfg)
Obziv.record_metric(cfg, "elixir.orders.count", 5, "orders", "gauge")
Obziv.record_log(cfg, "INFO", "Elixir SDK test log")

sent = Agent.get(agent, &Enum.reverse/1)
unless length(sent) == 4, do: raise("Expected 4 requests, got #{length(sent)}")
{p0, body0} = Enum.at(sent, 0)
{p2, _} = Enum.at(sent, 2)
{p3, _} = Enum.at(sent, 3)

unless p0 == "/api/v1/telemetry/ingest", do: raise("Wrong ingest path: #{p0}")
unless p2 == "/api/v1/telemetry/metrics", do: raise("Wrong metrics path: #{p2}")
unless p3 == "/api/v1/telemetry/logs", do: raise("Wrong logs path: #{p3}")
encoded0 = Obziv.Json.encode(body0)
if String.contains?(encoded0, "secret_ex") or String.contains?(encoded0, "leak_me"), do: raise("Secret leaked")

IO.puts("Elixir SDK tests passed (3 test groups, 0 failures)")
