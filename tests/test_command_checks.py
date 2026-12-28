"""Verify policy command tokens through the check command."""
from __future__ import annotations

import json

from support import FixtureCase, output

__all__ = ()


class CommandCheckTests(FixtureCase):
    def test_workers_token_inside_a_longer_argument_is_a_usage_error(self) -> None:
        for bad_arg in ("-n{workers}", "--workers={workers}"):
            with self.subTest(bad_arg=bad_arg):
                self.write_config(
                    'schema = 2\n\n[checks.tests]\nadapter = "tests"\n[checks.tests.python]\n'
                    f"run = {json.dumps(['{python}', '-m', 'unittest', bad_arg])}\n"
                )
                result, document = self.run_json()
                self.assertEqual(result.returncode, 2, output(result))
                self.assertEqual(document["decision"], "error")
                self.assertIn("standalone {workers}", result.stderr)
                self.assertIn(bad_arg, result.stderr)
