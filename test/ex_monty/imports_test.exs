defmodule ExMonty.ImportsTest do
  use ExUnit.Case, async: true

  alias ExMonty.{Mount, PseudoFS, Sandbox}

  describe "default search through the os handler" do
    test "imports a module from the working directory" do
      fs =
        PseudoFS.new() |> PseudoFS.put_file("/helpers.py", "def double(x):\n    return x * 2\n")

      assert {:ok, 42, ""} = Sandbox.run("import helpers\nhelpers.double(21)", os: fs)
    end

    test "searches the :cwd" do
      fs = PseudoFS.new() |> PseudoFS.put_file("/lib/helpers.py", "VALUE = 7\n")

      assert {:ok, 7, ""} = Sandbox.run("import helpers\nhelpers.VALUE", os: fs, cwd: "/lib")

      assert {:error, %ExMonty.Exception{type: :module_not_found_error}} =
               Sandbox.run("import helpers", os: fs)
    end

    # relative imports arrive with monty v1.8 (pydantic/monty#1313)
    test "packages and submodules" do
      fs =
        PseudoFS.new()
        |> PseudoFS.put_file("/pkg/__init__.py", "from pkg.a import f\n")
        |> PseudoFS.put_file("/pkg/a.py", "from pkg import b\ndef f():\n    return b.G + 1\n")
        |> PseudoFS.put_file("/pkg/b.py", "G = 41\n")

      code = """
      from pkg import f
      import pkg.b
      [f(), pkg.b.__file__, pkg.__file__]
      """

      assert {:ok, [42, "/pkg/b.py", "/pkg/__init__.py"], ""} = Sandbox.run(code, os: fs)
    end

    test "a module runs once per run" do
      fs = PseudoFS.new() |> PseudoFS.put_file("/noisy.py", "print('loaded')\n")
      assert {:ok, nil, "loaded\n"} = Sandbox.run("import noisy\nimport noisy\nNone", os: fs)
    end

    test "a missing module raises ModuleNotFoundError" do
      assert {:error, %ExMonty.Exception{type: :module_not_found_error, message: msg}} =
               Sandbox.run("import nope", os: PseudoFS.new())

      assert msg =~ "nope"
    end

    test "a failing read_text handler fails the import, a refusal skips the file" do
      os = fn result ->
        %{read_text: fn [{:path, _}], _ -> result end}
      end

      assert {:error, %ExMonty.Exception{message: "disk on fire"}} =
               Sandbox.run("import helpers", os: os.({:error, :os_error, "disk on fire"}))

      assert {:error, %ExMonty.Exception{type: :module_not_found_error}} =
               Sandbox.run("import helpers", os: os.({:error, :permission_error, "no"}))
    end

    test "without any os handler or mounts nothing is importable" do
      assert {:error, %ExMonty.Exception{type: :module_not_found_error}} =
               Sandbox.run("import helpers")
    end
  end

  describe "a custom :import handler" do
    test "answers with a module file, and sees the module and search path" do
      test_pid = self()

      os = %{
        import: fn [module, search_path], _ ->
          send(test_pid, {:import, module, search_path})
          {:module_file, "/virtual/#{module}.py", "NAME = #{inspect(module)}\n"}
        end
      }

      assert {:ok, ["mod", "/virtual/mod.py"], ""} =
               Sandbox.run("import mod\n[mod.NAME, mod.__file__]", os: os, cwd: "/work")

      assert_received {:import, "mod", ["/work"]}
    end

    test ":not_found and errors" do
      assert {:error, %ExMonty.Exception{type: :module_not_found_error}} =
               Sandbox.run("import x", os: %{import: fn _, _ -> :not_found end})

      assert {:error, %ExMonty.Exception{type: :import_error, message: "too deep"}} =
               Sandbox.run("import x",
                 os: %{import: fn _, _ -> {:error, :import_error, "too deep"} end}
               )
    end

    test "a module file must have an absolute .py path" do
      assert {:error, _} =
               Sandbox.run("import x", os: %{import: fn _, _ -> {:module_file, "x.py", ""} end})
    end
  end

  describe "mounts" do
    setup do
      tmp =
        Path.join(System.tmp_dir!(), "ex_monty_imports_#{:erlang.unique_integer([:positive])}")

      File.mkdir_p!(tmp)
      on_exit(fn -> File.rm_rf!(tmp) end)
      %{tmp: tmp}
    end

    test "modules in a mount import, and the os handler can shadow them", %{tmp: tmp} do
      File.write!(Path.join(tmp, "helpers.py"), "SOURCE = 'mount'\n")
      mounts = Mount.new!() |> Mount.add!("/lib", tmp, :read_only)

      assert {:ok, "mount", _} =
               Sandbox.run("import helpers\nhelpers.SOURCE", mounts: mounts, cwd: "/lib")

      os = %{
        read_text: fn
          [{:path, "/lib/helpers.py"}], _ -> {:ok, "SOURCE = 'handler'\n"}
          _, _ -> {:error, :file_not_found_error, "nope"}
        end
      }

      assert {:ok, "handler", _} =
               Sandbox.run("import helpers\nhelpers.SOURCE", mounts: mounts, cwd: "/lib", os: os)
    end
  end

  test "import_candidates/2 lists the search in order, and rejects invalid names" do
    assert Sandbox.import_candidates("pkg.mod", ["/a", "/b/"]) ==
             ["/a/mod/__init__.py", "/a/mod.py", "/b/mod/__init__.py", "/b/mod.py"]

    assert Sandbox.import_candidates("../etc", ["/a"]) == []
    assert Sandbox.import_candidates("x", ["relative"]) == []
  end

  test "relative paths resolve against :cwd" do
    fs = PseudoFS.new() |> PseudoFS.put_file("/data/notes.txt", "hi")
    code = "from pathlib import Path\nPath('notes.txt').read_text()"
    assert {:ok, "hi", ""} = Sandbox.run(code, os: fs, cwd: "/data")
  end
end
