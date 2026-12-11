import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from qnx_doctor.elf import inspect_elf
from qnx_doctor.ifs import validate_buildfile
from qnx_doctor.pidin import analyze_pidin
from qnx_doctor.slog import analyze_slog, parse_slog
from qnx_doctor.trace import analyze_trace_csv

EX = os.path.join(os.path.dirname(__file__), "..", "examples")


def read(name):
    with open(os.path.join(EX, name), encoding="utf-8") as fh:
        return fh.read()


class SlogTest(unittest.TestCase):
    def test_parse_and_burst(self):
        rep = analyze_slog(read("slog2info.txt"))
        self.assertEqual(rep.total, 49)
        self.assertEqual(rep.error_count, 8)
        self.assertEqual(len(rep.bursts), 1)
        self.assertEqual(rep.worst[0].severity, 1)

    def test_unparsed_counted(self):
        records, unparsed = parse_slog("garbage line\n")
        self.assertEqual((len(records), unparsed), (0, 1))


class PidinTest(unittest.TestCase):
    def test_blocked_and_inversion(self):
        rep = analyze_pidin(read("pidin.txt"))
        self.assertEqual(rep.total_threads, 8)
        states = {t.state for t in rep.suspect}
        self.assertIn("MUTEX", states)
        self.assertIn("SEND", states)
        # sensorhub prio 30 waits on logger pid 6300 (max prio 10)
        self.assertEqual(len(rep.inversions), 1)
        self.assertIn("sensorhub", rep.inversions[0]["thread"])


class IfsTest(unittest.TestCase):
    def test_good_buildfile(self):
        rep = validate_buildfile(read("gateway.build"),
                                 search_dirs=[os.path.join(EX, "payload")])
        self.assertTrue(rep.ok, rep.errors)
        self.assertTrue(rep.has_boot_block)
        self.assertTrue(rep.script_reopens_console)
        self.assertGreater(rep.total_payload_bytes, 0)

    def test_missing_file_and_duplicate(self):
        text = "/bin/a=missing-binary\n/bin/a=also-missing\n"
        rep = validate_buildfile(text, search_dirs=[EX])
        self.assertFalse(rep.ok)
        self.assertTrue(any("duplicate" in e for e in rep.errors))
        self.assertTrue(any("not found" in e for e in rep.errors))

    def test_no_script_warns(self):
        rep = validate_buildfile("/bin/a=a\n", check_host_files=False)
        self.assertTrue(any("startup script" in w for w in rep.warnings))


class ElfTest(unittest.TestCase):
    def test_qnx_aarch64_fixture(self):
        with open(os.path.join(EX, "sensorhub-qnx-aarch64.elf"), "rb") as fh:
            rep = inspect_elf(fh.read())
        self.assertTrue(rep.is_elf)
        self.assertEqual(rep.machine, "AArch64")
        self.assertTrue(rep.looks_like_qnx, rep.qnx_markers)
        self.assertIn("libc.so.5", rep.needed)
        self.assertEqual(rep.suggested_qcc_variant, "gcc_ntoaarch64le")

    def test_not_elf(self):
        self.assertFalse(inspect_elf(b"hello").is_elf)

    def test_host_binary_has_no_qnx_markers(self):
        with open(sys.executable, "rb") as fh:
            rep = inspect_elf(fh.read())
        self.assertTrue(rep.is_elf)
        self.assertFalse(rep.looks_like_qnx)


class TraceTest(unittest.TestCase):
    def test_gap_over_budget(self):
        rep = analyze_trace_csv(read("tracelogger.csv"), budget=2000)
        self.assertEqual(rep.events, 200)
        self.assertEqual(len(rep.over_budget), 1)
        self.assertGreater(rep.gap_max, 9000)
        self.assertAlmostEqual(rep.gap_p50, 1000)


if __name__ == "__main__":
    unittest.main()
