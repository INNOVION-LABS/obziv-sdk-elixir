defmodule Obziv.Json do
  @moduledoc false

  def encode(nil), do: "null"
  def encode(true), do: "true"
  def encode(false), do: "false"
  def encode(n) when is_integer(n), do: Integer.to_string(n)
  def encode(f) when is_float(f), do: Float.to_string(f)
  def encode(a) when is_atom(a), do: encode(Atom.to_string(a))

  def encode(s) when is_binary(s) do
    "\"" <> escape_string(s) <> "\""
  end

  def encode(list) when is_list(list) do
    "[" <> Enum.map_join(list, ",", &encode/1) <> "]"
  end

  def encode(map) when is_map(map) do
    pairs =
      Enum.map_join(map, ",", fn {k, v} ->
        encode(to_string(k)) <> ":" <> encode(v)
      end)

    "{" <> pairs <> "}"
  end

  defp escape_string(s) do
    s
    |> String.replace("\\", "\\\\")
    |> String.replace("\"", "\\\"")
    |> String.replace("\n", "\\n")
    |> String.replace("\r", "\\r")
    |> String.replace("\t", "\\t")
  end
end

defmodule Obziv do
  @moduledoc """
  Zero-dependency Elixir & Phoenix SDK for Obziv observability, distributed tracing, and AI monitoring.
  Uses Erlang's built-in `:inets`/`:httpc`/`:ssl` and process dictionary trace propagation.
  """

  @version "0.1.2"
  @default_ingest_url "https://ingest.obziv.com"
  @max_buffered_spans 5000
  @default_ignore_paths MapSet.new([
                          "/health",
                          "/health/",
                          "/healthz",
                          "/healthz/",
                          "/ready",
                          "/ready/",
                          "/livez",
                          "/livez/",
                          "/metrics",
                          "/metrics/"
                        ])

  @sensitive_keys [
    "authorization",
    "api_key",
    "apikey",
    "token",
    "secret",
    "password",
    "passwd",
    "pwd",
    "x-api-key",
    "cookie",
    "set-cookie",
    "credit_card",
    "card_number",
    "cvv",
    "ssn",
    "private_key",
    "jwt",
    "session",
    "bearer",
    "pin"
  ]

  def config(opts \\ []) do
    :inets.start()
    :ssl.start()

    %{
      api_key: String.trim(Keyword.get(opts, :api_key) || System.get_env("OBZIV_API_KEY", "")),
      ingest_url:
        (Keyword.get(opts, :ingest_url) || System.get_env("OBZIV_INGEST_URL") || @default_ingest_url)
        |> String.trim_trailing("/"),
      service_name: Keyword.get(opts, :service_name) || System.get_env("OBZIV_SERVICE_NAME", "elixir-service"),
      environment: Keyword.get(opts, :environment) || System.get_env("OBZIV_ENVIRONMENT", "production"),
      transport: Keyword.get(opts, :transport)
    }
  end

  def init(opts \\ []) do
    cfg = config(opts)
    ensure_buffer()
    cfg
  end

  defp ensure_buffer do
    case Process.whereis(:obziv_span_buffer) do
      nil ->
        case Agent.start_link(fn -> %{spans: %{}, count: 0, last_err_s: 0} end, name: :obziv_span_buffer) do
          {:ok, pid} -> pid
          {:error, {:already_started, pid}} -> pid
        end

      pid ->
        pid
    end
  end

  def sensitive_key?(key) do
    kl = key |> to_string() |> String.downcase()
    Enum.any?(@sensitive_keys, &String.contains?(kl, &1))
  end

  def redact_text(text) when is_binary(text) do
    text
    |> then(fn t ->
      Regex.replace(
        ~r/("[^"]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[^"]*"\s*:\s*)("[^"\\]*(?:\\.[^"\\]*)*"|[^,}\]\s]+)/i,
        t,
        "\\1\"***REDACTED***\""
      )
    end)
    |> then(fn t ->
      Regex.replace(
        ~r/\b([a-z0-9_.-]*(?:password|passwd|pwd|secret|token|api_?key|authorization|cookie|credit_?card|card_?number|cvv|ssn|private_?key|jwt|session|bearer)[a-z0-9_.-]*\s*[:=]\s*)([^\s&;,"']+)/i,
        t,
        "\\1***REDACTED***"
      )
    end)
    |> then(fn t ->
      Regex.replace(~r/\bBearer\s+[A-Za-z0-9._~+\/=-]{8,}/i, t, "Bearer ***REDACTED***")
    end)
  end

  def sanitize_query_string(nil), do: ""
  def sanitize_query_string(""), do: ""

  def sanitize_query_string(raw_query) when is_binary(raw_query) do
    raw_query
    |> String.split("&", trim: true)
    |> Enum.map(fn part ->
      case String.split(part, "=", parts: 2) do
        [k, _v] ->
          if sensitive_key?(URI.decode_www_form(k)) do
            "#{k}=***REDACTED***"
          else
            part
          end

        _ ->
          part
      end
    end)
    |> Enum.join("&")
  end

  def sanitize_url(nil), do: ""
  def sanitize_url(""), do: ""

  def sanitize_url(raw_url) when is_binary(raw_url) do
    case URI.parse(String.trim(raw_url)) do
      %URI{scheme: scheme, host: host} = uri when is_binary(scheme) and is_binary(host) ->
        port_part = if uri.port && uri.port not in [80, 443], do: ":#{uri.port}", else: ""
        path_part = if uri.path in [nil, ""], do: "/", else: uri.path
        qs = sanitize_query_string(uri.query)
        q_part = if qs == "", do: "", else: "?#{qs}"
        "#{scheme}://#{host}#{port_part}#{path_part}#{q_part}"

      _ ->
        redact_text(raw_url)
    end
  end

  def sanitize_payload(nil), do: nil

  def sanitize_payload(val) when is_binary(val) do
    trimmed = String.trim(val)
    if trimmed == "", do: nil, else: trimmed |> redact_text() |> String.slice(0, 2000)
  end

  def sanitize_payload(val) when is_map(val) do
    Map.new(val, fn {k, v} ->
      if sensitive_key?(k), do: {k, "***REDACTED***"}, else: {k, sanitize_payload(v)}
    end)
  end

  def sanitize_payload(val) when is_list(val) do
    val |> Enum.take(20) |> Enum.map(&sanitize_payload/1)
  end

  def sanitize_payload(val), do: val

  def active_trace do
    {Process.get(:obziv_trace_id), Process.get(:obziv_span_id)}
  end

  defp capture_caller_location do
    case Process.info(self(), :current_stacktrace) do
      {:current_stacktrace, frames} ->
        Enum.find_value(frames, %{}, fn {mod, fun, arity, info} ->
          if mod in [__MODULE__, Process, :erl_eval, :elixir, :proc_lib] do
            nil
          else
            file = Keyword.get(info, :file)
            line = Keyword.get(info, :line)
            if file && line do
              %{
                file_path: to_string(file),
                line_number: line,
                function_name: "#{inspect(mod)}.#{fun}/#{arity}"
              }
            else
              nil
            end
          end
        end)

      _ ->
        %{}
    end
  end

  def trace_span(cfg, name, kind \\ "internal", attributes \\ %{}, fun) when is_function(fun, 0) do
    {prev_t, prev_s} = active_trace()
    trace_id = prev_t || gen_id("trc_ex")
    span_id = gen_id("spn")
    caller_loc = capture_caller_location()
    Process.put(:obziv_trace_id, trace_id)
    Process.put(:obziv_span_id, span_id)
    start_dt = DateTime.utc_now()
    start_us = System.monotonic_time(:microsecond)

    try do
      res = fun.()
      dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)

      span =
        Map.merge(caller_loc, %{
          trace_id: trace_id,
          span_id: span_id,
          name: name,
          kind: kind,
          start_time: DateTime.to_iso8601(start_dt),
          end_time: DateTime.to_iso8601(DateTime.utc_now()),
          duration_ms: dur_ms,
          status_code: "OK",
          attributes: attributes
        })

      span = if prev_s, do: Map.put(span, :parent_span_id, prev_s), else: span
      emit_span(cfg, span)
      res
    rescue
      err ->
        dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)

        span =
          Map.merge(caller_loc, %{
            trace_id: trace_id,
            span_id: span_id,
            name: name,
            kind: kind,
            start_time: DateTime.to_iso8601(start_dt),
            end_time: DateTime.to_iso8601(DateTime.utc_now()),
            duration_ms: dur_ms,
            status_code: "ERROR",
            error_message: "#{inspect(err.__struct__)}: #{Exception.message(err)}",
            attributes: attributes
          })

        span = if prev_s, do: Map.put(span, :parent_span_id, prev_s), else: span
        emit_span(cfg, span)
        reraise err, __STACKTRACE__
    after
      restore_trace(prev_t, prev_s)
    end
  end

  def observe_job(cfg, name, attributes \\ %{}, fun) when is_function(fun, 0) do
    span_name =
      if String.starts_with?(name, "JOB ") or String.starts_with?(name, "CRON "),
        do: name,
        else: "JOB #{name}"

    {prev_t, prev_s} = active_trace()
    trace_id = gen_id("trc_job")
    span_id = gen_id("spn_job")
    caller_loc = capture_caller_location()
    Process.put(:obziv_trace_id, trace_id)
    Process.put(:obziv_span_id, span_id)
    start_dt = DateTime.utc_now()
    start_us = System.monotonic_time(:microsecond)
    attrs = Map.merge(%{"process.component" => "worker"}, attributes)

    try do
      res = fun.()
      dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)

      emit_span(
        cfg,
        Map.merge(caller_loc, %{
          trace_id: trace_id,
          span_id: span_id,
          name: span_name,
          kind: "worker",
          start_time: DateTime.to_iso8601(start_dt),
          end_time: DateTime.to_iso8601(DateTime.utc_now()),
          duration_ms: dur_ms,
          status_code: "OK",
          attributes: attrs
        })
      )

      res
    rescue
      err ->
        dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)

        emit_span(
          cfg,
          Map.merge(caller_loc, %{
            trace_id: trace_id,
            span_id: span_id,
            name: span_name,
            kind: "worker",
            start_time: DateTime.to_iso8601(start_dt),
            end_time: DateTime.to_iso8601(DateTime.utc_now()),
            duration_ms: dur_ms,
            status_code: "ERROR",
            error_message: "#{inspect(err.__struct__)}: #{Exception.message(err)}",
            attributes: attrs
          })
        )

        reraise err, __STACKTRACE__
    after
      restore_trace(prev_t, prev_s)
    end
  end

  def trace_external(cfg, method, url, fun) when is_function(fun, 0) do
    clean = sanitize_url(url)
    uri = URI.parse(clean)
    host = uri.host || ""
    path = if uri.path in [nil, ""], do: "/", else: uri.path
    upper = String.upcase(to_string(method))
    name = if host == "", do: "#{upper} #{path}", else: "#{upper} #{host}#{path}"

    trace_span(
      cfg,
      name,
      "external",
      %{
        "http.method" => upper,
        "http.url" => clean,
        "http.host" => host,
        "http.path" => path,
        "process.component" => "external"
      },
      fun
    )
  end

  def capture_exception(cfg, err, attributes \\ %{}) do
    {active_t, active_s} = active_trace()
    now = DateTime.to_iso8601(DateTime.utc_now())
    err_type = if is_exception(err), do: inspect(err.__struct__), else: "RuntimeError"
    err_msg = if is_exception(err), do: Exception.message(err), else: to_string(err)

    span = %{
      trace_id: active_t || gen_id("trc_err"),
      span_id: gen_id("spn_err"),
      name: "exception: #{err_type}",
      kind: "internal",
      start_time: now,
      end_time: now,
      duration_ms: 0.0,
      status_code: "ERROR",
      error_message: "#{err_type}: #{err_msg}",
      attributes: Map.merge(%{"error.type" => err_type}, attributes)
    }

    span = if active_s, do: Map.put(span, :parent_span_id, active_s), else: span
    emit_span(cfg, span)
  end

  def trace_http_request(cfg, method, path, headers, remote_addr \\ nil, req_payload \\ nil, fun)
      when is_function(fun, 0) do
    [path_only | rest_q] = String.split(path, "?", parts: 2)
    raw_query = List.first(rest_q) || ""

    if String.starts_with?(path_only, "/static/") or MapSet.member?(@default_ignore_paths, path_only) do
      case fun.() do
        {code, _body} when is_integer(code) -> code
        code -> code
      end
    else
      lower =
        headers
        |> Enum.into(%{}, fn {k, v} -> {String.downcase(to_string(k)), to_string(v)} end)

      trace_id = Map.get(lower, "x-trace-id") || Map.get(lower, "x-request-id") || gen_id("trc_ex")
      span_id = gen_id("spn_root")
      {prev_t, prev_s} = active_trace()
      Process.put(:obziv_trace_id, trace_id)
      Process.put(:obziv_span_id, span_id)

      start_dt = DateTime.utc_now()
      start_us = System.monotonic_time(:microsecond)

      try do
        raw_result = fun.()

        {status, resp_payload} =
          case raw_result do
            {code, body} when is_integer(code) -> {code, body}
            code -> {code, nil}
          end

        dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)
        is_err = is_integer(status) and status >= 500
        safe_qs = sanitize_query_string(raw_query)

        attrs =
          %{
            "http.method" => String.upcase(method),
            "http.path" => path_only,
            "http.route" => path_only,
            "http.status_code" => status,
            "http.client_ip" => extract_client_ip(lower, remote_addr),
            "http.user_agent" => Map.get(lower, "user-agent"),
            "process.component" => "api"
          }
          |> then(fn m ->
            if safe_qs != "", do: Map.put(m, "http.query_string", safe_qs), else: m
          end)
          |> then(fn m ->
            case Map.get(lower, "referer") do
              nil -> m
              r -> Map.put(m, "http.referer", sanitize_url(r))
            end
          end)

        span = %{
          trace_id: trace_id,
          span_id: span_id,
          name: "#{String.upcase(method)} #{path_only}",
          kind: "http",
          start_time: DateTime.to_iso8601(start_dt),
          end_time: DateTime.to_iso8601(DateTime.utc_now()),
          duration_ms: dur_ms,
          status_code: if(is_err, do: "ERROR", else: "OK"),
          attributes: attrs
        }

        span =
          if is_err do
            err_msg = extract_json_error(resp_payload) || "HTTP #{status} on #{String.upcase(method)} #{path_only}"
            Map.put(span, :error_message, err_msg)
          else
            span
          end

        span =
          case sanitize_payload(req_payload) do
            nil -> span
            safe_in -> Map.put(span, :input_payload, safe_in)
          end

        span =
          case sanitize_payload(resp_payload) do
            nil -> span
            safe_out -> Map.put(span, :output_payload, safe_out)
          end

        emit_span(cfg, span)
        flush(cfg)
        status
      rescue
        err ->
          dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)

          emit_span(cfg, %{
            trace_id: trace_id,
            span_id: span_id,
            name: "#{String.upcase(method)} #{path_only}",
            kind: "http",
            start_time: DateTime.to_iso8601(start_dt),
            end_time: DateTime.to_iso8601(DateTime.utc_now()),
            duration_ms: dur_ms,
            status_code: "ERROR",
            error_message: "#{inspect(err.__struct__)}: #{Exception.message(err)}",
            attributes: %{
              "http.method" => String.upcase(method),
              "http.path" => path_only,
              "http.status_code" => 500,
              "http.client_ip" => extract_client_ip(lower, remote_addr),
              "process.component" => "api"
            }
          })

          flush(cfg)
          reraise err, __STACKTRACE__
      after
        restore_trace(prev_t, prev_s)
      end
    end
  end

  def trace_db(cfg, db_system, sql, fun) when is_function(fun, 0) do
    start_dt = DateTime.utc_now()
    start_us = System.monotonic_time(:microsecond)
    {active_t, active_s} = active_trace()
    caller_loc = capture_caller_location()

    try do
      res = fun.()

      if active_t do
        dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)
        op = sql |> String.trim() |> String.split() |> List.first("QUERY") |> String.upcase()

        emit_span(
          cfg,
          Map.merge(caller_loc, %{
            trace_id: active_t,
            span_id: gen_id("spn_db"),
            parent_span_id: active_s,
            name: op,
            kind: "db",
            start_time: DateTime.to_iso8601(start_dt),
            end_time: DateTime.to_iso8601(DateTime.utc_now()),
            duration_ms: dur_ms,
            status_code: "OK",
            attributes: %{
              "db.system" => db_system,
              "db.operation" => op,
              "db.statement" => String.slice(sql, 0, 500),
              "process.component" => "db"
            }
          })
        )
      end

      res
    rescue
      err ->
        dur_ms = Float.round((System.monotonic_time(:microsecond) - start_us) / 1000.0, 2)
        op = sql |> String.trim() |> String.split() |> List.first("QUERY") |> String.upcase()

        emit_span(
          cfg,
          Map.merge(caller_loc, %{
            trace_id: active_t || gen_id("trc_db"),
            span_id: gen_id("spn_db"),
            parent_span_id: active_s,
            name: op,
            kind: "db",
            start_time: DateTime.to_iso8601(start_dt),
            end_time: DateTime.to_iso8601(DateTime.utc_now()),
            duration_ms: dur_ms,
            status_code: "ERROR",
            error_message: Exception.message(err),
            attributes: %{"db.system" => db_system, "db.operation" => op, "process.component" => "db"}
          })
        )

        reraise err, __STACKTRACE__
    end
  end

  def record_metric(cfg, name, value, unit \\ "", metric_type \\ "gauge", attributes \\ %{}) do
    if cfg.api_key != "" do
      payload = %{
        service_name: cfg.service_name,
        environment: cfg.environment,
        metrics: [
          %{
            name: name,
            value: value * 1.0,
            unit: unit,
            type: metric_type,
            timestamp: DateTime.to_iso8601(DateTime.utc_now()),
            attributes: attributes
          }
        ]
      }

      post_json(cfg, "/api/v1/telemetry/metrics", payload)
    end

    :ok
  end

  def record_log(cfg, level, message, attributes \\ %{}) do
    if cfg.api_key != "" do
      {active_t, active_s} = active_trace()

      payload = %{
        service_name: cfg.service_name,
        environment: cfg.environment,
        logs: [
          %{
            level: level |> to_string() |> String.upcase(),
            message: to_string(message),
            timestamp: DateTime.to_iso8601(DateTime.utc_now()),
            trace_id: active_t,
            span_id: active_s,
            attributes: attributes
          }
        ]
      }

      post_json(cfg, "/api/v1/telemetry/logs", payload)
    end

    :ok
  end

  def flush(cfg) do
    ensure_buffer()

    batches =
      Agent.get_and_update(:obziv_span_buffer, fn state ->
        {state.spans, %{state | spans: %{}, count: 0}}
      end)

    Enum.each(batches, fn {tid, rev_spans} ->
      spans = Enum.reverse(rev_spans)
      root = Enum.find(spans, &(!Map.has_key?(&1, :parent_span_id))) || hd(spans)

      post_json(cfg, "/api/v1/telemetry/ingest", %{
        trace_id: tid,
        name: Map.get(root, :name, "elixir.trace"),
        service_name: cfg.service_name,
        environment: cfg.environment,
        spans: spans
      })
    end)

    :ok
  end

  def extract_client_ip(lower_headers, remote_addr \\ nil) do
    candidates =
      ([Map.get(lower_headers, "cf-connecting-ip"), Map.get(lower_headers, "true-client-ip")] ++
         (Map.get(lower_headers, "x-forwarded-for", "") |> String.split(",") |> Enum.map(&String.trim/1)) ++
         [Map.get(lower_headers, "x-real-ip"), remote_addr])
      |> Enum.reject(&(&1 in [nil, ""]))

    Enum.find(candidates, &(not private_ip?(&1))) || List.first(candidates) || ""
  end

  defp private_ip?(ip) do
    case :inet.parse_address(String.to_charlist(String.trim(ip))) do
      {:ok, {127, _, _, _}} -> true
      {:ok, {10, _, _, _}} -> true
      {:ok, {192, 168, _, _}} -> true
      {:ok, {172, b, _, _}} when b >= 16 and b <= 31 -> true
      {:ok, {169, 254, _, _}} -> true
      {:ok, {0, 0, 0, 0, 0, 0, 0, 1}} -> true
      {:ok, _} -> false
      _ -> true
    end
  end

  defp extract_json_error(raw) when is_binary(raw) do
    case Regex.run(~r/"(?:error|message|detail)"\s*:\s*"((?:[^"\\]|\\.)*)"/, raw) do
      [_, msg] -> msg |> String.replace("\\\"", "\"") |> String.slice(0, 400)
      _ -> nil
    end
  end

  defp extract_json_error(_), do: nil

  defp extract_code_context(file_path, line_number, radius \\ 5)
       when is_binary(file_path) and is_integer(line_number) and line_number > 0 do
    norm = String.replace(file_path, "\\", "/")

    if String.contains?(norm, "/deps/") do
      nil
    else
      resolved =
        if Path.type(file_path) == :absolute do
          file_path
        else
          Path.expand(file_path)
        end

      case File.read(resolved) do
        {:ok, body} ->
          all_lines = String.split(body, ~r/\r?\n/)
          total = length(all_lines)

          if line_number > total do
            nil
          else
            start_line = max(1, line_number - radius)
            end_line = min(total, line_number + radius)

            lines =
              all_lines
              |> Enum.slice(start_line - 1, end_line - start_line + 1)
              |> Enum.with_index(start_line)
              |> Enum.map(fn {text, ln} ->
                clipped =
                  if String.length(text) > 240,
                    do: String.slice(text, 0, 240) <> "…",
                    else: text

                safe =
                  Regex.replace(
                    ~r/(obz_live_[A-Za-z0-9_\-]{12,}|sk-[A-Za-z0-9_\-]{16,}|gh[pousr]_[A-Za-z0-9]{16,}|Bearer\s+[A-Za-z0-9._~+\/=-]{12,})/i,
                    clipped,
                    "***REDACTED***"
                  )

                %{line_number: ln, content: safe, is_target: ln == line_number}
              end)

            %{
              start_line: start_line,
              end_line: end_line,
              target_line: line_number,
              lines: lines
            }
          end

        _ ->
          nil
      end
    end
  rescue
    _ -> nil
  end

  defp extract_code_context(_, _, _), do: nil

  defp attach_code_context(span) when is_map(span) do
    fp = Map.get(span, :file_path)
    ln = Map.get(span, :line_number)
    attrs = Map.get(span, :attributes) || %{}

    if is_binary(fp) and is_integer(ln) and ln > 0 and not Map.has_key?(attrs, "code.context") do
      case extract_code_context(fp, ln) do
        nil -> span
        ctx -> Map.put(span, :attributes, Map.put(attrs, "code.context", ctx))
      end
    else
      span
    end
  end

  defp emit_span(%{api_key: ""}, _span), do: :ok

  defp emit_span(%{transport: tx}, span) when is_function(tx, 1) do
    tx.(attach_code_context(span))
    :ok
  end

  defp emit_span(_cfg, span) do
    span = attach_code_context(span)
    ensure_buffer()
    tid = Map.get(span, :trace_id) || gen_id("trc_ex")

    Agent.update(:obziv_span_buffer, fn state ->
      if state.count >= @max_buffered_spans do
        state
      else
        updated = Map.update(state.spans, tid, [span], &[span | &1])
        %{state | spans: updated, count: state.count + 1}
      end
    end)

    :ok
  end

  defp post_json(%{transport: tx}, path, payload) when is_function(tx, 2) do
    tx.(path, payload)
    :ok
  end

  defp post_json(%{api_key: ""}, _path, _payload), do: :ok

  defp post_json(cfg, path, payload) do
    url = String.to_charlist(cfg.ingest_url <> path)
    body = Obziv.Json.encode(payload)

    headers = [
      {~c"x-api-key", String.to_charlist(cfg.api_key)},
      {~c"user-agent", String.to_charlist("obziv-sdk-elixir/#{@version}")}
    ]

    ssl_opts =
      try do
        [verify: :verify_peer, cacerts: :public_key.cacerts_get()]
      rescue
        _ -> [verify: :verify_none]
      end

    http_opts = [timeout: 4_000, connect_timeout: 3_000, ssl: ssl_opts]

    case :httpc.request(:post, {url, headers, ~c"application/json", body}, http_opts, []) do
      {:ok, {{_, status, _}, _, resp_body}} when status >= 400 ->
        log_rejection(status, to_string(resp_body))

      _ ->
        :ok
    end
  rescue
    _ -> :ok
  end

  defp log_rejection(status, body) do
    ensure_buffer()
    now_s = System.system_time(:second)

    should_log =
      Agent.get_and_update(:obziv_span_buffer, fn state ->
        if now_s - state.last_err_s >= 60 do
          {true, %{state | last_err_s: now_s}}
        else
          {false, state}
        end
      end)

    if should_log do
      detail = extract_json_error(body) || String.trim(body)
      msg = if detail == "", do: "HTTP #{status}", else: String.slice(detail, 0, 320)
      IO.puts(:stderr, "[Obziv] Telemetry rejected (HTTP #{status}): #{msg}")
    end
  end

  defp restore_trace(prev_t, prev_s) do
    if prev_t, do: Process.put(:obziv_trace_id, prev_t), else: Process.delete(:obziv_trace_id)
    if prev_s, do: Process.put(:obziv_span_id, prev_s), else: Process.delete(:obziv_span_id)
  end

  defp gen_id(prefix) do
    hex = :crypto.strong_rand_bytes(6) |> Base.encode16(case: :lower)
    "#{prefix}_#{hex}"
  end

  def version, do: @version
end
