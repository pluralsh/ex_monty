defmodule ExMonty.Sandbox do
  @moduledoc """
  High-level handler for interactive Python execution.

  The Sandbox automates the start/resume loop by dispatching name lookups,
  function calls, dataclass method calls, and OS calls to handler callbacks.

  External function names are auto-detected at runtime: when Python code
  references an undefined name, the sandbox checks the `:functions` map and
  `:handler` module to decide whether to provide a function object or raise
  `NameError`. No upfront declaration of external functions is needed.

  Dataclass method calls are dispatched through the same function handlers as
  regular external function calls. The method name is looked up in the `:functions`
  map or dispatched to `handle_function/3` in the `:handler` module.

  ## Module-based Handler

      defmodule MyHandler do
        @behaviour ExMonty.Sandbox

        @impl true
        def handle_function("fetch", [url], _kwargs) do
          case Req.get(url) do
            {:ok, resp} -> {:ok, resp.body}
            {:error, _} -> {:error, :runtime_error, "fetch failed"}
          end
        end

        @impl true
        def handle_os(:read_text, [{:path, path}], _kwargs) do
          case File.read(path) do
            {:ok, content} -> {:ok, content}
            {:error, reason} -> {:error, :file_not_found_error, to_string(reason)}
          end
        end
      end

      {:ok, result, output} = ExMonty.Sandbox.run(code,
        inputs: %{"url" => "https://example.com"},
        handler: MyHandler,
        limits: %{max_duration_secs: 5.0}
      )

  ## Function Map Handler

      {:ok, result, output} = ExMonty.Sandbox.run(code,
        inputs: %{"x" => 1},
        functions: %{
          "fetch" => fn [url], _kwargs -> {:ok, "response"} end
        }
      )

  ## Clock Handlers

  `date.today()` and `datetime.now()` are surfaced as `:date_today` and
  `:datetime_now` os calls. Provide handlers in the `:os` map to control what
  "now" means (deterministic tests, time-travel, request timestamps, etc.):

      now = DateTime.utc_now()

      {:ok, _result, _} = ExMonty.Sandbox.run(
        "from datetime import datetime, timezone\\ndatetime.now(tz=timezone.utc).year",
        os: %{
          datetime_now: fn _args, _kwargs ->
            {:ok, {:datetime, %{
              year: now.year, month: now.month, day: now.day,
              hour: now.hour, minute: now.minute, second: now.second,
              microsecond: elem(now.microsecond, 0),
              offset_seconds: 0, tz_name: nil
            }}}
          end
        }
      )

  ## Host Filesystem Mounts

  For sandboxed access to real host directories, pass an `ExMonty.Mount`
  as the `:mounts` option:

      mounts =
        ExMonty.Mount.new!()
        |> ExMonty.Mount.add!("/data", "/var/lib/myapp/data", :read_only)

      ExMonty.Sandbox.run(code, mounts: mounts)

  `:mounts` composes with `:os` — mounts handle filesystem calls, the
  `:os` map handles non-filesystem fallbacks (`:getenv`,
  `:datetime_now`, etc.). See `ExMonty.Mount` for mode semantics, lease
  lifecycle, and security guarantees.

  ## Pseudo Filesystem

  Pass an `ExMonty.PseudoFS` as the `:os` option for sandboxed filesystem access:

      fs = ExMonty.PseudoFS.new()
        |> ExMonty.PseudoFS.put_file("/data/input.txt", "hello world")

      {:ok, result, output} = ExMonty.Sandbox.run(
        "from pathlib import Path; Path('/data/input.txt').read_text()",
        os: fs
      )
  """

  @default_callback_timeout 10_000
  @max_callback_error_chars 1_000

  @type handler_result :: {:ok, term()} | {:error, atom(), String.t()}

  @doc """
  Called when Python code invokes an external function.

  Should return `{:ok, value}` on success or `{:error, exc_type, message}` on failure.
  """
  @callback handle_function(name :: String.t(), args :: list(), kwargs :: map()) ::
              handler_result()

  @doc """
  Called when Python code performs an OS/filesystem operation.

  Optional — defaults to returning an error for all OS calls.
  """
  @callback handle_os(function :: atom(), args :: list(), kwargs :: map()) :: handler_result()

  @doc """
  Called when Python code references an undefined name.

  Return `{:ok, value}` to provide the value, or `:undefined` to raise `NameError`.
  For external functions, return `{:ok, {:function, name}}`.
  """
  @callback handle_name_lookup(name :: String.t()) :: {:ok, term()} | :undefined

  @optional_callbacks [handle_os: 3, handle_name_lookup: 1]

  @doc """
  Compiles and runs Python code with automatic handler dispatch.

  ## Options

    * `:inputs` - map of input variable names to values (default: `%{}`)
    * `:handler` - module implementing `ExMonty.Sandbox` behaviour
    * `:functions` - map of function name strings to handler fns `(args, kwargs -> result)`
    * `:os` - OS call handler. Can be:
      * An `ExMonty.PseudoFS` struct for in-memory filesystem
      * A map of `%{atom => fn args, kwargs -> result}` for per-function handlers
    * `:mounts` - an `ExMonty.Mount` for host filesystem access. Composes
      with `:os` (mounts handle FS calls; `:os` map handles non-FS fallback
      calls like `:getenv` or `:datetime_now`). Unmounted paths raise
      `PermissionError`.
    * `:limits` - resource limits map (default: `nil`)
    * `:script_name` - script name for tracebacks (default: `"main.py"`)
    * `:cwd` - absolute virtual working directory: relative paths resolve
      against it and top-level imports search it (default: `"/"`)
    * `:callback_timeout` - maximum milliseconds for each external callback
      (default: `10_000`; use `:infinity` to disable). Callbacks run in isolated,
      monitored processes, so `self()` and the process dictionary refer to the
      callback worker rather than the `Sandbox.run/2` caller.

  Either `:handler` or `:functions` must be provided for external function calls.
  OS calls require either `:os` or `handle_os/3` in the `:handler` module.

  ## Examples

      {:ok, result, output} = ExMonty.Sandbox.run(
        "result = fetch('https://example.com')",
        handler: MyHandler
      )

      {:ok, result, output} = ExMonty.Sandbox.run(
        "result = double(21)",
        functions: %{
          "double" => fn [x], _kwargs -> {:ok, x * 2} end
        }
      )

      # With pseudo filesystem
      fs = ExMonty.PseudoFS.new()
        |> ExMonty.PseudoFS.put_file("/config.json", ~s({"key": "value"}))

      {:ok, result, output} = ExMonty.Sandbox.run(
        ~s(from pathlib import Path; Path('/config.json').read_text()),
        os: fs
      )
  """
  @spec run(String.t(), keyword()) :: {:ok, term(), String.t()} | {:error, term()}
  def run(code, opts \\ []) do
    inputs = Keyword.get(opts, :inputs, %{})
    handler = Keyword.get(opts, :handler)
    functions = opts |> Keyword.get(:functions, %{}) |> normalize_function_handlers()
    os_handlers = opts |> Keyword.get(:os, %{}) |> normalize_os_handlers()
    limits = Keyword.get(opts, :limits, nil)
    script_name = Keyword.get(opts, :script_name, "main.py")
    cwd = Keyword.get(opts, :cwd)
    mounts = Keyword.get(opts, :mounts)
    callback_timeout = Keyword.get(opts, :callback_timeout, @default_callback_timeout)

    input_names = inputs |> Map.keys() |> Enum.map(&to_string/1) |> Enum.sort()

    compile_opts = [
      inputs: input_names,
      script_name: script_name,
      cwd: cwd
    ]

    with :ok <- validate_callback_timeout(callback_timeout),
         {:ok, runner} <- ExMonty.compile(code, compile_opts) do
      run_with_optional_mounts(runner, inputs, limits, %{
        handler: handler,
        functions: functions,
        os: os_handlers,
        mounts: mounts,
        callback_timeout: callback_timeout,
        instances: %{}
      })
    end
  end

  defp run_with_optional_mounts(runner, inputs, limits, %{mounts: nil} = state) do
    with {:ok, progress} <- ExMonty.start(runner, inputs, limits: limits) do
      state = Map.put(state, :lease, nil)
      loop(progress, state, [])
    end
  end

  defp run_with_optional_mounts(
         runner,
         inputs,
         limits,
         %{mounts: %ExMonty.Mount{} = mounts} = state
       ) do
    case ExMonty.Mount.checkout(mounts) do
      {:error, :mount_in_use} = err ->
        err

      {:ok, lease} ->
        try do
          state = Map.put(state, :lease, lease)

          with {:ok, progress} <-
                 ExMonty.start_with_mounts(runner, lease, inputs, limits: limits) do
            loop(progress, state, [])
          end
        after
          ExMonty.Mount.release(lease)
        end
    end
  end

  defp loop(progress, state, acc_output) do
    case progress do
      {:name_lookup, name, snapshot, output} ->
        acc_output = [output | acc_output]

        case resolve_name(name, state) do
          # Monty has no error variant for name lookups, so a raising, timed-out,
          # or error-returning handler cannot resume into a Python exception.
          # Surface the real reason instead of the opaque strict-decode failure
          # that passing an {:error, _, _} tuple to `resume/2` would produce.
          {:error, _type, message} ->
            {:error, message}

          result ->
            case resume_from(snapshot, result, state) do
              {:ok, next_progress} ->
                loop(next_progress, state, acc_output)

              {:error, reason} ->
                {:error, reason}
            end
        end

      {:function_call, %ExMonty.FunctionCall{} = call, snapshot, output} ->
        acc_output = [output | acc_output]
        {state, result} = function_result(call.name, call.args, call.kwargs, state)

        case resume_from(snapshot, result, state) do
          {:ok, next_progress} ->
            loop(next_progress, state, acc_output)

          {:error, reason} ->
            {:error, reason}
        end

      {:method_call, %ExMonty.FunctionCall{} = call, snapshot, output} ->
        acc_output = [output | acc_output]

        {state, result} =
          case Map.fetch(state.instances, call.object_id) do
            {:ok, receiver} ->
              function_result(call.name, [receiver | call.args], call.kwargs, state)

            :error ->
              {state, {:error, :attribute_error, "unknown receiver for method '#{call.name}'"}}
          end

        case resume_from(snapshot, result, state) do
          {:ok, next_progress} ->
            loop(next_progress, state, acc_output)

          {:error, reason} ->
            {:error, reason}
        end

      {:os_call, %ExMonty.OsCall{} = call, snapshot, output} ->
        acc_output = [output | acc_output]
        {state, result} = dispatch_os(call.function, call.args, call.kwargs, state)

        case resume_from(snapshot, result, state) do
          {:ok, next_progress} ->
            loop(next_progress, state, acc_output)

          {:error, reason} ->
            {:error, reason}
        end

      {:resolve_futures, _futures, _output} ->
        {:error,
         "Sandbox.run/2 cannot resolve pending futures; use the low-level start/resume API"}

      {:complete, value, output} ->
        {:ok, value, acc_output |> Enum.reverse([output]) |> IO.iodata_to_binary()}
    end
  end

  # Host dataclasses are proxies in the sandbox: their method calls are routed
  # back by instance id, so remember each instance a handler hands over, with
  # a fresh id (a handler returning an updated copy makes a new instance).
  defp function_result(name, args, kwargs, state) do
    case dispatch_function(name, args, kwargs, state) do
      {:ok, value} ->
        {value, instances} = register_instances(value, state.instances)
        {%{state | instances: instances}, {:ok, value}}

      error ->
        {state, error}
    end
  end

  defp register_instances(%ExMonty.Dataclass{fields: fields} = dc, instances)
       when is_map(fields) do
    {fields, instances} =
      Enum.reduce(fields, {%{}, instances}, fn {k, v}, {acc, instances} ->
        {v, instances} = register_instances(v, instances)
        {Map.put(acc, k, v), instances}
      end)

    id = uuid4()
    dc = %{dc | fields: fields, instance_id: id}
    {dc, Map.put(instances, id, dc)}
  end

  defp register_instances(%_{} = struct, instances), do: {struct, instances}

  defp register_instances(map, instances) when is_map(map) do
    Enum.reduce(map, {%{}, instances}, fn {k, v}, {acc, instances} ->
      {v, instances} = register_instances(v, instances)
      {Map.put(acc, k, v), instances}
    end)
  end

  defp register_instances(list, instances) when is_list(list) do
    Enum.map_reduce(list, instances, &register_instances/2)
  end

  defp register_instances(tuple, instances) when is_tuple(tuple) and tuple_size(tuple) <= 16 do
    {items, instances} =
      tuple |> Tuple.to_list() |> Enum.map_reduce(instances, &register_instances/2)

    {List.to_tuple(items), instances}
  end

  defp register_instances(value, instances), do: {value, instances}

  defp uuid4 do
    <<a::48, _::4, b::12, _::2, c::62>> = :crypto.strong_rand_bytes(16)

    <<a::48, 4::4, b::12, 2::2, c::62>>
    |> Base.encode16(case: :lower)
    |> then(fn <<p1::binary-8, p2::binary-4, p3::binary-4, p4::binary-4, p5::binary-12>> ->
      Enum.join([p1, p2, p3, p4, p5], "-")
    end)
  end

  defp resolve_name(name, state) do
    cond do
      Map.has_key?(state.functions, name) ->
        {:ok, {:function, name}}

      state.handler != nil and function_exported?(state.handler, :handle_name_lookup, 1) ->
        case invoke_callback(
               fn -> state.handler.handle_name_lookup(name) end,
               state.callback_timeout
             ) do
          {:ok, result} -> normalize_name_lookup_result(result)
          {:error, _, _} = error -> error
        end

      state.handler != nil and function_exported?(state.handler, :handle_function, 3) ->
        # If the handler has handle_function, assume it can handle any name
        {:ok, {:function, name}}

      true ->
        :undefined
    end
  end

  defp dispatch_function(name, args, kwargs, state) do
    cond do
      Map.has_key?(state.functions, name) ->
        case invoke_callback(
               fn -> state.functions[name].(args, kwargs) end,
               state.callback_timeout
             ) do
          {:ok, result} -> normalize_handler_result(result)
          {:error, _, _} = error -> error
        end

      state.handler != nil and function_exported?(state.handler, :handle_function, 3) ->
        case invoke_callback(
               fn -> state.handler.handle_function(name, args, kwargs) end,
               state.callback_timeout
             ) do
          {:ok, result} -> normalize_handler_result(result)
          {:error, _, _} = error -> error
        end

      true ->
        {:error, :name_error, "function '#{name}' is not defined"}
    end
  end

  @doc """
  The files an `import` of `module` may be read from, in search order: for
  each directory of `search_path`, `name/__init__.py` then `name.py`.

  A module name with a component that isn't an identifier has none, and only
  the first 32 absolute directories are searched. Paths are not normalized.
  """
  @spec import_candidates(String.t(), [String.t()]) :: [String.t()]
  def import_candidates(module, search_path) when is_binary(module) and is_list(search_path),
    do: ExMonty.Native.import_candidates(module, search_path)

  defp dispatch_os(:import, args, kwargs, state) do
    if has_os_handler?(state, :import) do
      {state, import_handler_result(args, kwargs, state)}
    else
      find_module_file(args, state)
    end
  end

  defp dispatch_os(function, args, kwargs, state),
    do: dispatch_os_handler(function, args, kwargs, state)

  defp has_os_handler?(%{os: %ExMonty.PseudoFS{}}, function), do: function != :import

  defp has_os_handler?(state, function) do
    (is_map(state.os) and Map.has_key?(state.os, function)) or
      (state.handler != nil and function_exported?(state.handler, :handle_os, 3))
  end

  # an :import handler answers with a module file, :not_found, a host module
  # value or an error, so its result isn't normalized like other os calls'
  defp import_handler_result(args, kwargs, state) do
    invoke = fn ->
      case state.os do
        %{import: fun} -> fun.(args, kwargs)
        _ -> state.handler.handle_os(:import, args, kwargs)
      end
    end

    case invoke_callback(invoke, state.callback_timeout) do
      {:ok, {:module_file, path, source} = file} when is_binary(path) and is_binary(source) ->
        file

      {:ok, :not_found} ->
        :not_found

      {:ok, {:ok, :not_found}} ->
        :not_found

      {:ok, {:ok, {:module_file, _, _} = file}} ->
        file

      {:ok, result} ->
        normalize_handler_result(result)

      {:error, _, _} = error ->
        error
    end
  end

  # The default search: each candidate is read through the `:read_text`
  # handler, then the mounts if the handler doesn't serve it, in monty's
  # order, so a handler can serve or shadow a module without a mount.
  defp find_module_file([module, search_path], state)
       when is_binary(module) and is_list(search_path) do
    module
    |> import_candidates(search_path)
    |> Enum.reduce_while({state, :not_found}, fn path, {state, acc} ->
      {state, read} = read_module(path, state)

      case read do
        {:ok, source} when is_binary(source) -> {:halt, {state, {:module_file, path, source}}}
        {:ok, _} -> {:halt, {state, invalid_module_source()}}
        :missing -> {:cont, {state, acc}}
        {:error, _, _} = error -> {:halt, {state, error}}
      end
    end)
  end

  defp find_module_file(_args, state),
    do: {state, {:error, :runtime_error, "invalid import call"}}

  defp invalid_module_source,
    do:
      {:error, :runtime_error,
       "invalid return type: Path.read_text for an import must return a str"}

  @missing_module_errors [
    :file_not_found_error,
    :permission_error,
    :not_a_directory_error,
    :is_a_directory_error
  ]

  defp read_module(path, state) do
    {state, result} =
      if has_os_handler?(state, :read_text) do
        dispatch_os_handler(:read_text, [{:path, path}], %{}, state)
      else
        {state, :no_handler}
      end

    case result do
      {:error, type, _} when type in @missing_module_errors -> {state, :missing}
      :no_handler -> {state, read_module_from_mounts(path, state)}
      result -> {state, result}
    end
  end

  defp read_module_from_mounts(_path, %{lease: nil}), do: :missing

  defp read_module_from_mounts(path, %{lease: lease}) do
    case ExMonty.Native.mount_read_module(lease.ref, path) do
      {:ok, source} -> {:ok, source}
      :missing -> :missing
      :not_handled -> :missing
      %ExMonty.Exception{type: type, message: message} -> {:error, type, message || ""}
    end
  end

  defp dispatch_os_handler(function, args, kwargs, state) do
    os = state.os

    {new_os, result} =
      cond do
        is_struct(os, ExMonty.PseudoFS) ->
          {new_fs, result} =
            try do
              case ExMonty.PseudoFS.handle_os(os, function, args, kwargs) do
                {%ExMonty.PseudoFS{} = new_fs, result} -> {new_fs, result}
                result -> {os, result}
              end
            rescue
              e -> {os, {:error, :runtime_error, Exception.message(e)}}
            end

          {new_fs, normalize_handler_result(result)}

        is_map(os) and Map.has_key?(os, function) ->
          result = invoke_callback(fn -> os[function].(args, kwargs) end, state.callback_timeout)

          {os, normalize_callback_result(result)}

        state.handler != nil and function_exported?(state.handler, :handle_os, 3) ->
          result =
            invoke_callback(
              fn -> state.handler.handle_os(function, args, kwargs) end,
              state.callback_timeout
            )

          {os, normalize_callback_result(result)}

        # When a mount lease is active, defer to upstream's
        # OsFunction::on_no_handler (PermissionError on FS, RuntimeError
        # on non-FS) by signalling :no_handler back to Rust.
        state.lease != nil ->
          {os, :no_handler}

        true ->
          {os, {:error, :os_error, "OS operation '#{function}' is not permitted"}}
      end

    {%{state | os: new_os}, result}
  end

  # Routes resume calls through the mount-aware variants when a lease is
  # active so the Rust loop intercepts mount-handled FS ops.
  defp resume_from(snapshot, result, %{lease: nil}), do: ExMonty.resume(snapshot, result)

  defp resume_from(snapshot, result, %{lease: lease}),
    do: ExMonty.resume_with_mounts(snapshot, result, lease)

  defp normalize_handler_result({:ok, _} = ok), do: ok

  defp normalize_handler_result({:error, type, message})
       when is_atom(type) and is_binary(message) do
    {:error, type, message}
  end

  defp normalize_handler_result({:error, message}) when is_binary(message) do
    {:error, :runtime_error, message}
  end

  defp normalize_handler_result(_other) do
    {:error, :runtime_error, "handler returned an invalid result"}
  end

  defp normalize_name_lookup_result({:ok, _} = ok), do: ok
  defp normalize_name_lookup_result(:undefined), do: :undefined

  defp normalize_name_lookup_result({:error, type, message})
       when is_atom(type) and is_binary(message),
       do: {:error, type, message}

  defp normalize_name_lookup_result(_other),
    do: {:error, :runtime_error, "name lookup handler returned an invalid result"}

  defp normalize_callback_result({:ok, result}), do: normalize_handler_result(result)
  defp normalize_callback_result({:error, _, _} = error), do: error

  defp validate_callback_timeout(:infinity), do: :ok

  defp validate_callback_timeout(timeout) when is_integer(timeout) and timeout > 0,
    do: :ok

  defp validate_callback_timeout(_timeout),
    do: {:error, "callback_timeout must be a positive integer or :infinity"}

  # Execute foreign callback code outside the Sandbox.run/2 process. A tiny
  # watchdog monitors both processes: if the caller dies, the worker is killed;
  # if the worker exits (including an uncatchable `:kill`), the caller receives
  # a normal Python RuntimeError instead of being taken down with it.
  defp invoke_callback(fun, timeout) when is_function(fun, 0) do
    parent = self()
    token = make_ref()

    {worker, monitor} =
      spawn_monitor(fn ->
        callback_worker(parent, token, fun)
      end)

    deadline =
      case timeout do
        :infinity -> :infinity
        milliseconds -> System.monotonic_time(:millisecond) + milliseconds
      end

    await_callback(worker, monitor, token, deadline, timeout)
  end

  defp callback_worker(parent, token, fun) do
    worker = self()
    watchdog = spawn(fn -> callback_watchdog(parent, worker) end)

    receive do
      {:callback_watchdog_ready, ^watchdog} -> :ok
    end

    result =
      try do
        {:returned, fun.()}
      rescue
        exception -> {:raised, safe_exception_message(exception)}
      catch
        kind, reason -> {:caught, kind, safe_inspect(reason)}
      end

    send(parent, {:ex_monty_callback_done, token, result})
  end

  defp callback_watchdog(parent, worker) do
    parent_monitor = Process.monitor(parent)
    worker_monitor = Process.monitor(worker)
    send(worker, {:callback_watchdog_ready, self()})

    receive do
      {:DOWN, ^parent_monitor, :process, ^parent, _reason} ->
        Process.exit(worker, :kill)

      {:DOWN, ^worker_monitor, :process, ^worker, _reason} ->
        :ok
    end
  end

  defp await_callback(worker, monitor, token, :infinity, _original_timeout) do
    receive do
      {:ex_monty_callback_done, ^token, result} ->
        Process.demonitor(monitor, [:flush])
        callback_outcome(result)

      {:DOWN, ^monitor, :process, ^worker, _reason} ->
        {:error, :runtime_error, "callback process exited before returning"}
    end
  end

  defp await_callback(worker, monitor, token, deadline, original_timeout) do
    remaining = max(deadline - System.monotonic_time(:millisecond), 0)

    receive do
      {:ex_monty_callback_done, ^token, result} ->
        Process.demonitor(monitor, [:flush])
        callback_outcome(result)

      {:DOWN, ^monitor, :process, ^worker, _reason} ->
        {:error, :runtime_error, "callback process exited before returning"}
    after
      remaining ->
        Process.exit(worker, :kill)

        receive do
          {:DOWN, ^monitor, :process, ^worker, _reason} -> :ok
        end

        # If the callback raced the deadline, its completion signal precedes
        # the worker's DOWN signal. Remove that stale, now-ignored reply so it
        # cannot leak into the caller mailbox after a timeout.
        receive do
          {:ex_monty_callback_done, ^token, _result} -> :ok
        after
          0 -> :ok
        end

        {:error, :timeout_error, "callback timed out after #{original_timeout} ms"}
    end
  end

  defp callback_outcome({:returned, value}), do: {:ok, value}
  defp callback_outcome({:raised, message}), do: {:error, :runtime_error, message}

  defp callback_outcome({:caught, kind, reason}) do
    {:error, :runtime_error, "callback #{kind}: #{reason}"}
  end

  defp safe_exception_message(exception) do
    try do
      exception
      |> Exception.message()
      |> bounded_message()
    rescue
      _ -> "callback raised an exception"
    catch
      _, _ -> "callback raised an exception"
    end
  end

  defp safe_inspect(term) do
    try do
      term
      |> inspect(limit: 20, printable_limit: 200, width: 80, structs: false)
      |> bounded_message()
    rescue
      _ -> "unprintable callback reason"
    catch
      _, _ -> "unprintable callback reason"
    end
  end

  defp bounded_message(message) when is_binary(message),
    do: String.slice(message, 0, @max_callback_error_chars)

  defp bounded_message(_message), do: "invalid callback error message"

  defp normalize_function_handlers(functions) when is_map(functions) do
    Enum.into(functions, %{}, fn {k, v} -> {to_string(k), v} end)
  end

  defp normalize_function_handlers(functions), do: functions

  @os_function_by_name %{
    "exists" => :exists,
    "is_file" => :is_file,
    "is_dir" => :is_dir,
    "is_symlink" => :is_symlink,
    "read_text" => :read_text,
    "read_bytes" => :read_bytes,
    "write_text" => :write_text,
    "write_bytes" => :write_bytes,
    "append_text" => :append_text,
    "append_bytes" => :append_bytes,
    "open" => :open,
    "mkdir" => :mkdir,
    "unlink" => :unlink,
    "rmdir" => :rmdir,
    "iterdir" => :iterdir,
    "stat" => :stat,
    "rename" => :rename,
    "resolve" => :resolve,
    "absolute" => :absolute,
    "getenv" => :getenv,
    "get_environ" => :get_environ,
    "date_today" => :date_today,
    "datetime_now" => :datetime_now,
    "scan" => :scan,
    "write_bytes_at" => :write_bytes_at,
    "create_exclusive" => :create_exclusive,
    "urandom" => :urandom,
    "time" => :time,
    "sleep" => :sleep,
    "async_sleep" => :async_sleep,
    "import" => :import,
    "import_stubs" => :import_stubs,
    "get_type_hints" => :get_type_hints
  }

  defp normalize_os_handlers(%ExMonty.PseudoFS{} = fs), do: fs

  defp normalize_os_handlers(os) when is_map(os) do
    Enum.reduce(os, %{}, fn {k, v}, acc ->
      case os_key_to_atom(k) do
        {:ok, atom} -> Map.put(acc, atom, v)
        :error -> acc
      end
    end)
  end

  defp normalize_os_handlers(os), do: os

  defp os_key_to_atom(key) when is_atom(key) do
    if key in Map.values(@os_function_by_name), do: {:ok, key}, else: :error
  end

  defp os_key_to_atom(key) when is_binary(key) do
    case Map.fetch(@os_function_by_name, key) do
      {:ok, atom} -> {:ok, atom}
      :error -> :error
    end
  end

  defp os_key_to_atom(_), do: :error
end
