import asyncio
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

from gdb_mcp.server import (
    gdb_address_info,
    gdb_attach,
    gdb_backtrace,
    gdb_breakpoint_commands,
    gdb_checksec,
    gdb_close_session,
    gdb_continue,
    gdb_continue_and_context,
    gdb_create_session,
    gdb_current_location,
    gdb_delete_breakpoint,
    gdb_detach,
    gdb_disassemble,
    gdb_elf_info,
    gdb_eval_expression,
    gdb_frame_variables,
    gdb_info_files,
    gdb_launch_gdbserver,
    gdb_list_breakpoints,
    gdb_load_core,
    gdb_memory_mappings,
    gdb_nearpc,
    gdb_print,
    gdb_pwn_context,
    gdb_read_memory,
    gdb_rr_record,
    gdb_run,
    gdb_run_and_context,
    gdb_select_frame,
    gdb_set_breakpoint,
    gdb_set_remote_paths,
    gdb_set_watchpoint,
    gdb_shared_libraries,
    gdb_source,
    gdb_stack_arguments,
    gdb_start_rr_replay_session,
    gdb_telescope,
    gdb_thread_apply_all_backtrace,
    gdb_threads,
    gdb_vmmap_structured,
    runtime_config,
)
from gdb_mcp.session import SessionManager

ROOT = Path(__file__).resolve().parents[1]
SAMPLE = ROOT / "tests" / "fixtures" / "sample.c"
ATTACH_TARGET = ROOT / "tests" / "fixtures" / "attach_target.c"
COMPAT_CPP = ROOT / "tests" / "fixtures" / "compat_cpp.cpp"
COMPAT_SHARED = ROOT / "tests" / "fixtures" / "compat_shared.c"
COMPAT_PIE = ROOT / "tests" / "fixtures" / "compat_pie.c"


async def compile_fixture(test: unittest.TestCase, source: Path, binary: Path) -> None:
    compiler = await asyncio.create_subprocess_exec(
        "cc",
        "-g",
        "-gdwarf-4",
        "-O0",
        str(source),
        "-o",
        str(binary),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    _, stderr = await compiler.communicate()
    if compiler.returncode != 0:
        test.fail(stderr.decode(errors="replace"))


class GdbSessionSmokeTests(unittest.TestCase):
    def test_cpp_debugging_smoke(self) -> None:
        if shutil.which("c++") is None:
            self.skipTest("c++ is not available; install a C++ compiler")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_cpp_smoke())

    async def _run_cpp_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "compat-cpp"
            compiler = await asyncio.create_subprocess_exec(
                "c++",
                "-g",
                "-gdwarf-4",
                "-O0",
                str(COMPAT_CPP),
                "-o",
                str(binary),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            _, stderr = await compiler.communicate()
            if compiler.returncode != 0:
                self.fail(stderr.decode(errors="replace"))

            created = await gdb_create_session(program=str(binary), startup_timeout=10)
            self.assertTrue(created["ok"], created)
            session_id = created["session"]["session_id"]
            try:
                breakpoint = await gdb_set_breakpoint(session_id, "compat::add")
                self.assertTrue(breakpoint["ok"], breakpoint)
                context = await gdb_run_and_context(session_id, timeout=10.0)
                self.assertTrue(context["ok"], context)
                self.assertIn("compat::add", context["location"]["func"])
                evaluated = await gdb_eval_expression(session_id, "left + right")
                self.assertTrue(evaluated["ok"], evaluated)
                self.assertEqual(evaluated["results"]["value"], "42")
            finally:
                await gdb_close_session(session_id)

    def test_optimized_pie_and_shared_library_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_optimized_pie_shared_smoke())

    async def _run_optimized_pie_shared_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            library = directory / "libcompat.so"
            binary = directory / "compat-pie"
            commands = [
                [
                    "cc",
                    "-g",
                    "-gdwarf-4",
                    "-O2",
                    "-fPIC",
                    "-shared",
                    str(COMPAT_SHARED),
                    "-o",
                    str(library),
                ],
                [
                    "cc",
                    "-g",
                    "-gdwarf-4",
                    "-O2",
                    "-fPIE",
                    "-pie",
                    str(COMPAT_PIE),
                    f"-L{directory}",
                    "-lcompat",
                    "-Wl,-rpath,$ORIGIN",
                    "-o",
                    str(binary),
                ],
            ]
            for command in commands:
                compiler = await asyncio.create_subprocess_exec(
                    *command,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                _, stderr = await compiler.communicate()
                if compiler.returncode != 0:
                    self.fail(stderr.decode(errors="replace"))

            created = await gdb_create_session(program=str(binary), startup_timeout=10)
            self.assertTrue(created["ok"], created)
            session_id = created["session"]["session_id"]
            try:
                breakpoint = await gdb_set_breakpoint(session_id, "shared_add")
                self.assertTrue(breakpoint["ok"], breakpoint)
                context = await gdb_run_and_context(session_id, timeout=10.0)
                self.assertTrue(context["ok"], context)
                self.assertIn("shared_add", context["location"]["func"])

                libraries = await gdb_shared_libraries(session_id)
                self.assertTrue(libraries["ok"], libraries)
                self.assertTrue(
                    any(
                        "libcompat.so" in str(library_row)
                        for library_row in libraries["results"]["shared-libraries"]
                    ),
                    libraries,
                )

                if shutil.which("readelf") is not None:
                    security = await gdb_checksec(session_id=session_id)
                    self.assertTrue(security["ok"], security)
                    self.assertTrue(security["security"]["pie"])
            finally:
                await gdb_close_session(session_id)

    def test_multiple_sessions_and_breakpoint_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_smoke())

    async def _run_smoke(self) -> None:
        manager = SessionManager()
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sample"
            await compile_fixture(self, SAMPLE, binary)

            try:
                first = await manager.create(program=str(binary), startup_timeout=10)
                second = await manager.create(program=str(binary), startup_timeout=10)

                info = (await first.execute("info files", timeout=10)).to_dict()
                self.assertTrue(info["ok"], info)
                self.assertIn("Symbols from", info["console"])

                breakpoint = (await first.execute("break main", timeout=10)).to_dict()
                self.assertTrue(breakpoint["ok"], breakpoint)

                breakpoints = (await first.execute("-break-list", timeout=10)).to_dict()
                self.assertTrue(breakpoints["ok"], breakpoints)
                self.assertEqual(
                    breakpoints["results"]["BreakpointTable"]["body"][0]["bkpt"]["func"],
                    "main",
                )

                second_info = (await second.execute("info files", timeout=10)).to_dict()
                self.assertTrue(second_info["ok"], second_info)
                self.assertNotEqual(first.session_id, second.session_id)
            finally:
                await manager.close_all()

    def test_launch_gdbserver_with_ephemeral_port_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")
        if shutil.which("gdbserver") is None:
            self.skipTest("gdbserver is not available")

        asyncio.run(self._run_gdbserver_smoke())

    async def _run_gdbserver_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sample"
            await compile_fixture(self, SAMPLE, binary)

            launched = await gdb_launch_gdbserver(
                program=str(binary),
                listen="localhost:0",
                timeout=10.0,
            )
            self.assertTrue(launched["ok"], launched)
            session = launched["session"]
            session_id = session["session_id"]
            self.assertRegex(session["gdbserver_endpoint"], r"^localhost:[0-9]+$")
            self.assertNotEqual(session["gdbserver_endpoint"], "localhost:0")

            try:
                continued = await gdb_continue(session_id, timeout=10.0)
                self.assertTrue(continued["ok"], continued)
                self.assertEqual(continued["result_class"], "running")
                self.assertEqual(continued["stopped"]["reason"], "exited-normally")
            finally:
                await gdb_close_session(session_id)

    def test_rr_record_and_replay_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")
        if shutil.which("rr") is None:
            self.skipTest("rr is not available")

        asyncio.run(self._run_rr_smoke())

    async def _run_rr_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sample"
            trace_dir = Path(tmp) / "rr-sample-trace"
            await compile_fixture(self, SAMPLE, binary)

            recorded = await gdb_rr_record(
                str(binary),
                trace_dir=str(trace_dir),
                timeout=20.0,
            )
            if not recorded["ok"]:
                self.skipTest(f"rr record failed: {recorded}")

            replayed = await gdb_start_rr_replay_session(
                str(trace_dir),
                startup_timeout=20.0,
            )
            if not replayed["ok"]:
                self.skipTest(f"rr replay failed: {replayed}")

            session_id = replayed["session"]["session_id"]
            try:
                context = await gdb_current_location(session_id)
                self.assertTrue(context["ok"], context)
                reverse = await gdb_continue_and_context(session_id, timeout=10.0)
                self.assertTrue(reverse["ok"], reverse)
            finally:
                await gdb_close_session(session_id)

    def test_dedicated_inspection_tools_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_dedicated_inspection_smoke())

    async def _run_dedicated_inspection_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sample"
            await compile_fixture(self, SAMPLE, binary)

            created = await gdb_create_session(program=str(binary), startup_timeout=10)
            self.assertTrue(created["ok"], created)
            session_id = created["session"]["session_id"]
            try:
                source = await gdb_source(session_id, "main")
                self.assertTrue(source["ok"], source)
                self.assertIn("int value", source["console"])

                disassembly = await gdb_disassemble(session_id, location="main")
                self.assertTrue(disassembly["ok"], disassembly)
                self.assertIn("main", disassembly["console"])

                evaluated = await gdb_eval_expression(session_id, "2 + 40")
                self.assertTrue(evaluated["ok"], evaluated)
                self.assertEqual(evaluated["results"]["value"], "42")

                printed = await gdb_print(session_id, "2 + 40")
                self.assertTrue(printed["ok"], printed)
                self.assertIn("$", printed["console"])

                info_files = await gdb_info_files(session_id)
                self.assertTrue(info_files["ok"], info_files)
                self.assertIn("Symbols from", info_files["console"])

                breakpoint = await gdb_set_breakpoint(session_id, "main")
                self.assertTrue(breakpoint["ok"], breakpoint)
                run = await gdb_run(session_id, timeout=10.0)
                self.assertTrue(run["ok"], run)

                current = await gdb_current_location(session_id)
                self.assertTrue(current["ok"], current)
                self.assertEqual(current["frame"]["result_class"], "done")

                stack_args = await gdb_stack_arguments(session_id, max_frames=3)
                self.assertTrue(stack_args["ok"], stack_args)

                variables = await gdb_frame_variables(session_id, mode="all")
                self.assertTrue(variables["ok"], variables)

                all_threads = await gdb_thread_apply_all_backtrace(session_id, max_frames=3)
                self.assertTrue(all_threads["ok"], all_threads)

                mappings = await gdb_memory_mappings(session_id)
                self.assertTrue(mappings["ok"], mappings)

                structured_mappings = await gdb_vmmap_structured(session_id)
                self.assertTrue(structured_mappings["ok"], structured_mappings)
                self.assertGreater(structured_mappings["mapping_count"], 0)

                pc_info = await gdb_address_info(session_id, "$pc", read_string=False)
                self.assertTrue(pc_info["ok"], pc_info)
                self.assertIsNotNone(pc_info["mapping_info"])

                nearpc = await gdb_nearpc(session_id, lines=4, reverse=1)
                self.assertTrue(nearpc["ok"], nearpc)
                self.assertGreaterEqual(len(nearpc["instructions"]), 1)

                telescope = await gdb_telescope(session_id, count=2, max_depth=0)
                self.assertTrue(telescope["ok"], telescope)

                pwn_context = await gdb_pwn_context(session_id, telescope_count=2, nearpc_lines=4)
                self.assertTrue(pwn_context["ok"], pwn_context)

                if shutil.which("readelf") is not None:
                    checksec = await gdb_checksec(session_id=session_id)
                    self.assertTrue(checksec["ok"], checksec)
                    self.assertIn("pie", checksec["security"])

                    elf_info = await gdb_elf_info(session_id=session_id)
                    self.assertTrue(elf_info["ok"], elf_info)
                    self.assertGreater(elf_info["section_count"], 0)

                watchpoint = await gdb_set_watchpoint(session_id, "value")
                self.assertTrue(watchpoint["ok"], watchpoint)
            finally:
                await gdb_close_session(session_id)

            created = await gdb_create_session(program=str(binary), startup_timeout=10)
            self.assertTrue(created["ok"], created)
            session_id = created["session"]["session_id"]
            try:
                breakpoint = await gdb_set_breakpoint(session_id, "add")
                self.assertTrue(breakpoint["ok"], breakpoint)

                context = await gdb_run_and_context(session_id, timeout=10.0)
                self.assertTrue(context["ok"], context)
                self.assertEqual(context["stop_reason"], "breakpoint-hit")
                self.assertEqual(context["location"]["func"], "add")
                self.assertIn("add", context["summary"])
                self.assertGreaterEqual(len(context["backtrace"]), 2)
                locals_by_name = {
                    item["name"]: item.get("value") for item in context["locals"]
                }
                self.assertEqual(locals_by_name["a"], "2")
                self.assertEqual(locals_by_name["b"], "40")
                self.assertNotIn("raw", context)

                finished = await gdb_continue_and_context(session_id, timeout=10.0)
                self.assertTrue(finished["ok"], finished)
                self.assertEqual(finished["stop_reason"], "exited-normally")
                self.assertIn("value=42", finished["output"])
                self.assertIsNone(finished["location"])
            finally:
                await gdb_close_session(session_id)

    def test_attach_smoke(self) -> None:
        if not sys.platform.startswith("linux"):
            self.skipTest("attach smoke uses Linux ptrace behavior")
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_attach_smoke())

    async def _run_attach_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "attach-target"
            await compile_fixture(self, ATTACH_TARGET, binary)
            process = await asyncio.create_subprocess_exec(
                str(binary),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            session_id: str | None = None
            try:
                assert process.stdout is not None
                ready = await asyncio.wait_for(process.stdout.readline(), timeout=5.0)
                self.assertEqual(ready.decode(errors="replace").strip(), "ready")

                attached = await gdb_attach(
                    process.pid,
                    program=str(binary),
                    timeout=10.0,
                )
                if not attached["ok"] and "Operation not permitted" in str(attached):
                    self.skipTest(f"ptrace attach is not permitted: {attached}")
                self.assertTrue(attached["ok"], attached)
                session_id = attached["session"]["session_id"]

                evaluated = await gdb_eval_expression(session_id, "marker")
                self.assertTrue(evaluated["ok"], evaluated)
                self.assertEqual(evaluated["results"]["value"], "1234")

                detached = await gdb_detach(session_id)
                self.assertTrue(detached["ok"], detached)
            finally:
                if session_id is not None:
                    await gdb_close_session(session_id)
                if process.returncode is None:
                    process.terminate()
                    try:
                        await asyncio.wait_for(process.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        process.kill()
                        await process.wait()

    def test_load_core_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_load_core_smoke())

    async def _run_load_core_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "attach-target"
            core = Path(tmp) / "core.sample"
            await compile_fixture(self, ATTACH_TARGET, binary)

            gcore = await asyncio.create_subprocess_exec(
                "gdb",
                "-batch",
                "-q",
                str(binary),
                "-ex",
                "set confirm off",
                "-ex",
                "start",
                "-ex",
                f"gcore {core}",
                "-ex",
                "kill",
                "-ex",
                "quit",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    gcore.communicate(),
                    timeout=15.0,
                )
            except asyncio.TimeoutError:
                gcore.kill()
                stdout, stderr = await gcore.communicate()
                self.skipTest(
                    "gcore timed out: "
                    + (stdout + stderr).decode(errors="replace").strip()
                )
            if gcore.returncode != 0 or not core.exists():
                self.skipTest(
                    "gcore failed: "
                    + (stdout + stderr).decode(errors="replace").strip()
                )

            loaded = await gdb_load_core(str(core), program=str(binary), timeout=10.0)
            self.assertTrue(loaded["ok"], loaded)
            session_id = loaded["session"]["session_id"]
            try:
                sysroot = Path(tmp) / "sysroot"
                solib_search_path = Path(tmp) / "solib"
                sysroot.mkdir()
                solib_search_path.mkdir()

                paths = await gdb_set_remote_paths(
                    session_id,
                    sysroot=str(sysroot),
                    solib_search_path=str(solib_search_path),
                )
                self.assertTrue(paths["ok"], paths)
                self.assertEqual(len(paths["commands"]), 2)

                threads = await gdb_threads(session_id)
                self.assertTrue(threads["ok"], threads)
                self.assertIn("threads", threads["results"])

                backtrace = await gdb_backtrace(session_id, max_frames=5)
                self.assertTrue(backtrace["ok"], backtrace)
                self.assertGreaterEqual(
                    len(backtrace["results"].get("stack", [])),
                    1,
                    backtrace,
                )

                all_threads = await gdb_thread_apply_all_backtrace(session_id, max_frames=5)
                self.assertTrue(all_threads["ok"], all_threads)
                self.assertTrue(any("Thread" in line for line in all_threads["lines"]))

                evaluated = await gdb_eval_expression(session_id, "marker")
                self.assertTrue(evaluated["ok"], evaluated)
                self.assertEqual(evaluated["results"]["value"], "1234")
            finally:
                await gdb_close_session(session_id)

            spaced_core = Path(tmp) / "core with spaces.sample"
            await asyncio.to_thread(shutil.copy2, core, spaced_core)
            spaced_loaded = await gdb_load_core(
                str(spaced_core),
                program=str(binary),
                timeout=10.0,
            )
            self.assertTrue(spaced_loaded["ok"], spaced_loaded)
            spaced_session_id = spaced_loaded["session"]["session_id"]
            try:
                spaced_eval = await gdb_eval_expression(spaced_session_id, "marker")
                self.assertTrue(spaced_eval["ok"], spaced_eval)
                self.assertEqual(spaced_eval["results"]["value"], "1234")
            finally:
                await gdb_close_session(spaced_session_id)

    def test_regression_fixes_live_gdb_smoke(self) -> None:
        if shutil.which("cc") is None:
            self.skipTest("cc is not available")
        if shutil.which("gdb") is None:
            self.skipTest("gdb is not available")

        asyncio.run(self._run_regression_fixes_live_gdb_smoke())

    async def _run_regression_fixes_live_gdb_smoke(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            binary = Path(tmp) / "sample"
            await compile_fixture(self, SAMPLE, binary)
            created = await gdb_create_session(program=str(binary), startup_timeout=10)
            self.assertTrue(created["ok"], created)
            session_id = created["session"]["session_id"]
            previous_unsafe = runtime_config.allow_unsafe_execute
            try:
                bp = await gdb_set_breakpoint(session_id, "add")
                self.assertTrue(bp["ok"], bp)

                runtime_config.allow_unsafe_execute = True
                bp_cmds = await gdb_breakpoint_commands(
                    session_id,
                    "1",
                    ["silent", "continue"],
                )
                self.assertTrue(bp_cmds["ok"], bp_cmds)
                bp_list = await gdb_list_breakpoints(session_id)
                self.assertTrue(bp_list["ok"], bp_list)

                deleted = await gdb_delete_breakpoint(session_id, "1")
                self.assertTrue(deleted["ok"], deleted)
                bp_none = await gdb_set_breakpoint(session_id, "add")
                self.assertTrue(bp_none["ok"], bp_none)

                run_ctx = await gdb_run_and_context(session_id, timeout=10.0)
                self.assertTrue(run_ctx["ok"], run_ctx)
                self.assertEqual(run_ctx["location"]["func"], "add")

                args_f0 = await gdb_frame_variables(session_id, mode="args", output="summary")
                self.assertTrue(args_f0["ok"], args_f0)
                self.assertEqual(args_f0["variable_count"], 2)

                locs_f0 = await gdb_frame_variables(session_id, mode="locals", output="summary")
                self.assertTrue(locs_f0["ok"], locs_f0)
                self.assertEqual(locs_f0["variable_count"], 1)

                all_f0 = await gdb_frame_variables(session_id, mode="all", output="summary")
                self.assertTrue(all_f0["ok"], all_f0)
                self.assertEqual(all_f0["variable_count"], 3)

                sel = await gdb_select_frame(session_id, 1)
                self.assertTrue(sel["ok"], sel)
                args_f1 = await gdb_frame_variables(session_id, mode="args", output="summary")
                self.assertTrue(args_f1["ok"], args_f1)
                self.assertEqual(args_f1["variable_count"], 0)

                await gdb_select_frame(session_id, 0)
                full_mem = await gdb_read_memory(session_id, "(int *)&a", 8)
                self.assertTrue(full_mem["ok"], full_mem)
                page1 = await gdb_read_memory(session_id, "(int *)&a", 8, page_size=4)
                self.assertTrue(page1["ok"], page1)
                page2 = await gdb_read_memory(
                    session_id,
                    "(int *)&a",
                    8,
                    cursor=page1["pagination"]["next_cursor"],
                    page_size=4,
                )
                self.assertTrue(page2["ok"], page2)
                self.assertEqual(page2["read_address"], "((char *)((int *)&a))+4")
                full_hex = full_mem["results"]["memory"][0]["contents"]
                p1_hex = page1["results"]["memory"][0]["contents"]
                p2_hex = page2["results"]["memory"][0]["contents"]
                self.assertEqual(p1_hex + p2_hex, full_hex)
            finally:
                runtime_config.allow_unsafe_execute = previous_unsafe
                await gdb_close_session(session_id)

        if shutil.which("readelf") is not None and await asyncio.to_thread(
            Path("/usr/bin/ls").exists
        ):
            proc = await asyncio.create_subprocess_exec(
                "readelf",
                "-W",
                "-s",
                "--",
                "/usr/bin/ls",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()
            if "__stack_chk_fail" in stdout.decode(errors="replace"):
                checksec = await gdb_checksec(file_path="/usr/bin/ls")
                self.assertTrue(checksec["ok"], checksec)
                self.assertTrue(checksec["security"]["canary"])


if __name__ == "__main__":
    unittest.main()
