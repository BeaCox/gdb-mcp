import json
import random
import time
import unittest
from pathlib import Path

from gdb_mcp.mi import (
    MAX_NESTING_DEPTH,
    MIParseError,
    c_escape,
    parse_mi_record,
    quote_cli_command,
)

FIXTURES = Path(__file__).parent / "fixtures"


class MIParserTests(unittest.TestCase):
    def test_parse_result_tuple(self) -> None:
        record = parse_mi_record(
            '3^done,bkpt={number="1",type="breakpoint",addr="0x0000000000401136"}'
        )
        self.assertEqual(record.kind, "result")
        self.assertEqual(record.token, 3)
        self.assertEqual(record.record_class, "done")
        self.assertEqual(record.results["bkpt"]["number"], "1")
        self.assertEqual(record.results["bkpt"]["addr"], "0x0000000000401136")

    def test_parse_stopped_record(self) -> None:
        record = parse_mi_record(
            '*stopped,reason="breakpoint-hit",frame={func="main",file="main.c",line="7"}'
        )
        self.assertEqual(record.kind, "exec")
        self.assertEqual(record.record_class, "stopped")
        self.assertEqual(record.results["reason"], "breakpoint-hit")
        self.assertEqual(record.results["frame"]["func"], "main")

    def test_parse_stream_unescape(self) -> None:
        record = parse_mi_record('~"hello\\nworld"')
        self.assertEqual(record.kind, "stream")
        self.assertEqual(record.stream, "console")
        self.assertEqual(record.text, "hello\nworld")

    def test_parse_prompt_with_trailing_space(self) -> None:
        record = parse_mi_record("(gdb) ")
        self.assertEqual(record.kind, "prompt")

    def test_parse_list_of_results(self) -> None:
        record = parse_mi_record(
            '^done,threads=[{id="1",state="stopped"},{id="2",state="running"}]'
        )
        self.assertEqual(record.results["threads"][0]["id"], "1")
        self.assertEqual(record.results["threads"][1]["state"], "running")

    def test_parse_list_of_named_results_preserves_duplicates(self) -> None:
        record = parse_mi_record(
            '^done,stack=[frame={level="0",func="main"},frame={level="1",func="start"}]'
        )
        self.assertEqual(record.results["stack"][0]["frame"]["level"], "0")
        self.assertEqual(record.results["stack"][1]["frame"]["func"], "start")

    def test_parse_brace_enclosed_value_list_in_breakpoint_script(self) -> None:
        record = parse_mi_record(
            '6^done,BreakpointTable={nr_rows="1",nr_cols="6",hdr=[],'
            'body=[bkpt={number="1",type="breakpoint",disp="keep",enabled="y",'
            'script={"silent","continue"},original-location="add"}]}'
        )
        self.assertEqual(record.record_class, "done")
        bkpt = record.results["BreakpointTable"]["body"][0]["bkpt"]
        self.assertEqual(bkpt["script"], ["silent", "continue"])

    def test_quote_cli_command(self) -> None:
        command = quote_cli_command('print "hi"')
        self.assertEqual(command, '-interpreter-exec console "print \\"hi\\""')

    def test_c_escape(self) -> None:
        self.assertEqual(c_escape('a\\b"c\n'), '"a\\\\b\\"c\\n"')

    def test_parse_realistic_gdb_mi_transcript_fixture(self) -> None:
        records = [
            parse_mi_record(line)
            for line in (FIXTURES / "mi_transcript.txt").read_text(encoding="utf-8").splitlines()
        ]

        self.assertEqual(records[0].kind, "prompt")
        self.assertEqual(records[1].kind, "stream")
        self.assertEqual(records[1].stream, "console")
        self.assertIn("GNU gdb", records[1].text)
        self.assertEqual(records[2].stream, "log")

        thread_group = records[3]
        self.assertEqual(thread_group.kind, "notify")
        self.assertEqual(thread_group.record_class, "thread-group-added")
        self.assertEqual(thread_group.results["id"], "i1")

        error = records[6]
        self.assertEqual(error.kind, "result")
        self.assertEqual(error.record_class, "error")
        self.assertIn('"file"', error.results["msg"])

        stack = records[7]
        self.assertEqual(stack.token, 3)
        self.assertEqual(stack.record_class, "done")
        self.assertEqual(stack.results["stack"][0]["frame"]["func"], "main")
        self.assertEqual(
            stack.results["stack"][1]["frame"]["args"][0]["name"],
            "main",
        )
        self.assertEqual(
            stack.results["stack"][1]["frame"]["from"],
            "/lib/x86_64-linux-gnu/libc.so.6",
        )

        library = records[8]
        self.assertEqual(library.kind, "notify")
        self.assertEqual(library.record_class, "library-loaded")
        self.assertEqual(library.results["ranges"][0]["from"], "0x00007ffff7fcf000")

        stopped = records[9]
        self.assertEqual(stopped.kind, "exec")
        self.assertEqual(stopped.record_class, "stopped")
        self.assertEqual(stopped.results["reason"], "breakpoint-hit")
        self.assertEqual(stopped.results["frame"]["args"][0]["name"], "argc")

        self.assertEqual(records[10].stream, "target")
        self.assertEqual(records[10].text, "target output\n")

    def test_mi_transcript_matches_expected_parser_snapshot(self) -> None:
        actual = []
        for line in (FIXTURES / "mi_transcript.txt").read_text(encoding="utf-8").splitlines():
            record = parse_mi_record(line).to_dict()
            record.pop("raw")
            actual.append(record)

        expected = json.loads(
            (FIXTURES / "mi_transcript_expected.json").read_text(encoding="utf-8")
        )
        self.assertEqual(actual, expected)

    def test_parse_result_list_with_repeated_non_frame_keys(self) -> None:
        record = parse_mi_record(
            '=breakpoint-modified,bkpt={number="1",locations=[location={number="1.1",'
            'addr="0x401136"},location={number="1.2",addr="0x401142"}]}'
        )

        locations = record.results["bkpt"]["locations"]
        self.assertEqual(locations[0]["location"]["number"], "1.1")
        self.assertEqual(locations[1]["location"]["addr"], "0x401142")

    def test_parse_malformed_lines_raise_parse_error(self) -> None:
        malformed = [
            "not-mi-output",
            '~"unterminated',
            '4^done,broken={name="x"',
            "5^done,=bad",
            '6^done,items=[{name="x"},]',
        ]

        for line in malformed:
            with self.subTest(line=line):
                with self.assertRaises(MIParseError):
                    parse_mi_record(line)

    def test_parse_rejects_excessive_nesting_and_oversized_lines(self) -> None:
        deep_tuple = "1^done,a=" + ("{x=" * (MAX_NESTING_DEPTH + 2)) + '"1"' + (
            "}" * (MAX_NESTING_DEPTH + 2)
        )
        with self.assertRaisesRegex(MIParseError, "nesting depth"):
            parse_mi_record(deep_tuple)

        deep_list = "1^done,a=" + ("[" * (MAX_NESTING_DEPTH + 2)) + '"1"' + (
            "]" * (MAX_NESTING_DEPTH + 2)
        )
        with self.assertRaisesRegex(MIParseError, "nesting depth"):
            parse_mi_record(deep_list)

        with self.assertRaisesRegex(MIParseError, "exceeds limit"):
            parse_mi_record('~"' + ("a" * 128) + '"', max_line_length=64)

    def test_c_escape_and_stream_roundtrip_property(self) -> None:
        rng = random.Random(20260727)
        alphabet = (
            "abcXYZ0123456789 \t\n\r\a\b\f\v\\\"\'\0"
            + "".join(chr(code) for code in range(1, 32))
            + "中文路径€"
        )
        for _ in range(150):
            length = rng.randint(0, 48)
            sample = "".join(rng.choice(alphabet) for _ in range(length))
            encoded = c_escape(sample)
            parsed = parse_mi_record(f"~{encoded}")
            self.assertEqual(parsed.text, sample)

    def test_parse_c_string_octal_and_quote_escapes(self) -> None:
        record = parse_mi_record(r'~"\377\777\x41\'end"')
        self.assertEqual(record.text, "\xff?7A'end")

    def test_parse_broad_mi_corpus_in_bounded_time(self) -> None:
        corpus = [
            '10^done,bkpt={number="2",type="breakpoint",disp="keep",enabled="y",'
            'addr="<MULTIPLE>",locations=[{number="2.1",enabled="y",addr="0x401200",'
            'func="ns::Widget<int>::step(int const&)"},{number="2.2",enabled="y",'
            'addr="0x401240",func="ns::Widget<double>::step(double const&)"}]}',
            '=breakpoint-modified,bkpt={number="2",times="3"}',
            '11^done,wpt={number="3",exp="*(int*)0x7fffffffe010"}',
            '*stopped,reason="watchpoint-trigger",wpt={number="3",exp="x"},'
            'value={old="0",new="42"},thread-id="1",stopped-threads="all"',
            '&"warning: Loadable section \\".note.gnu.property\\" outside ELF segments\\n"',
        ]
        started = time.perf_counter()
        for _ in range(50):
            for line in corpus:
                record = parse_mi_record(line)
                self.assertIsNotNone(record.kind)
        self.assertLess(time.perf_counter() - started, 1.0)


if __name__ == "__main__":
    unittest.main()
