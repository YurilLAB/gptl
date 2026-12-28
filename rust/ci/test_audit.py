"""Exercise audit outcomes without contacting the advisory database or registry."""

import contextlib
import io
import subprocess
import unittest
from unittest.mock import patch

import audit


COMPLETE = "    Updating crates.io index\n    Scanning Cargo.lock for vulnerabilities\n"
TIMEOUT = COMPLETE + "error: couldn't check if the package is yanked: registry timeout\n"


class AuditTest(unittest.TestCase):
    def check(self, expected, *attempts):
        results = [subprocess.CompletedProcess([], code, text) for code, text in attempts]
        with patch.object(subprocess, "run", side_effect=results) as runner:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(audit.check(), expected)
            self.assertEqual(runner.call_count, len(attempts))
            self.assertIn("--deny", runner.call_args.args[0])
            self.assertIn("warnings", runner.call_args.args[0])
            self.assertEqual(runner.call_args.kwargs["stderr"], subprocess.STDOUT)

    def test_clean_audit_passes_once(self):
        self.check(0, (0, COMPLETE))

    def test_partial_lookup_requires_a_complete_retry(self):
        self.check(0, (0, TIMEOUT), (0, COMPLETE))

    def test_unavailable_index_fails_after_bounded_retries(self):
        for problem in [TIMEOUT, "warning: couldn't update crates.io index: unavailable",
                        "warning: couldn't open crates.io index: unavailable"]:
            with self.subTest(problem=problem):
                self.check(1, *[(0, problem)] * 3)

    def test_real_failures_are_never_retried(self):
        self.check(1, (1, TIMEOUT + "error: advisory denied\n"))
        self.check(1, (1, COMPLETE))
        self.check(1, (0, COMPLETE + "error: unexpected error\n"))

    def test_missing_checks_do_not_pass_silently(self):
        for output in ["", "Scanning Cargo.lock", "Updating crates.io index"]:
            self.check(1, (0, output))

    def test_tool_errors_and_timeouts_stop_the_job(self):
        for error in [FileNotFoundError(), subprocess.TimeoutExpired(audit.COMMAND, 180)]:
            with patch.object(subprocess, "run", side_effect=error) as runner:
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(audit.check(), 1)
                self.assertTrue(stderr.getvalue())
                runner.assert_called_once()


if __name__ == "__main__":
    unittest.main()
