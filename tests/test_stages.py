"""Burn-down admission uses the previous trusted stage and every ratchet."""
from unittest import mock

from quality_gate import stages

from support import BASE_CONFIG, FixtureCase, output
from quality_gate.adapters import load_config


COMMENTS = "comments.toml"
ENVIRONMENT = "environment.toml"
SETUP = """
[[stages]]
name = "documentation"
checks = ["comments"]

[[stages]]
name = "configuration"
checks = ["environment"]

[checks.comments]
adapter = "comments"
tier = 1
enforcement = "advisory"
baseline = "comments.toml"

[checks.environment]
adapter = "env_surface"
tier = 1
enforcement = "advisory"
baseline = "environment.toml"
"""
STAGED_CONFIG = BASE_CONFIG.replace(
    'checks = ["smoke"]', 'checks = ["smoke", "comments", "environment"]',
) + SETUP
SOURCE = (
    "import os\n"
    "# A stale observation.\n"
    "value = os.getenv('FIRST_OPTION')\n"
    "print(value)\n"
)
EMPTY_SOURCE = "print('valid source')\n"


def baseline_header(check, metric):
    return f'check = "{check}"\nmetric_version = "{metric}"\n'


def reasoned_entry(subject, bound):
    return f'\n[[entry]]\nsubject = "{subject}"\nbound = {bound}\nreason = "Fixture debt"\n'


class StageCase(FixtureCase):
    def setUp(self):
        super().setUp()
        self.comments_header = baseline_header("comments", "comments/1")
        self.environment_header = baseline_header("environment", "env-surface/1")
        self.add_file("a.py", SOURCE)
        self.write_config(STAGED_CONFIG)
        self.add_file(COMMENTS, self.comments_header)
        self.add_file(ENVIRONMENT, self.environment_header)
        self.commit_all()
        probe = self.run_qg("check", "--json")
        self.assertEqual(probe.returncode, 1, output(probe))
        measured = self.parse_json(probe)
        self.assertEqual(measured["decision"], "rejected", output(probe))
        self.subjects = {
            row["id"]: row["findings"][0]["subject"]
            for row in measured["checks"] if row["id"] in {"comments", "environment"}
        }
        self.add_file(COMMENTS, self.comments_header + reasoned_entry(self.subjects["comments"], 1))
        self.add_file(ENVIRONMENT, self.environment_header + reasoned_entry(self.subjects["environment"], 1))
        self.commit_all("Seed reasoned fixture debt")
        self.trusted = self.trusted_directory("HEAD")

    def check_trusted(self, code, *options):
        result = self.run_qg("check", "--json", "--full", "--policy-from", str(self.trusted), *options)
        self.assertEqual(result.returncode, code, output(result))
        return self.parse_json(result)

    def replace_source(self, text, *, target=None):
        self.add_file("a.py", text)
        message = "Change fixture source"
        if target is not None:
            message += f"\n\nQuality-Gate-Stage: {target}"
        self.commit_all(message)

    def test_debt_and_default_worklist_rank_the_original_stage_only(self):
        full = self.check_trusted(0)
        self.assertEqual(full["decision"], "accepted_with_exceptions")
        self.assertEqual(full["active_stage"], "documentation")
        debt = self.parse_json(self.run_qg("debt", "--json", "--revision", "HEAD"))
        self.assertEqual((debt["active_stage"], debt["debt"]), ("documentation", 2))
        ranked = self.parse_json(self.run_qg("worklist", "--json"))
        self.assertEqual({row["check"] for row in ranked["rows"]}, {"comments"})
        ranked = self.parse_json(self.run_qg("worklist", "--json", "environment"))
        self.assertEqual({row["check"] for row in ranked["rows"]}, {"environment"})

    def test_stage_target_requires_explicit_full_trusted_check(self):
        self.replace_source(SOURCE.replace("# A stale observation.\n", ""), target="documentation")
        result, targeted = self.run_json("--policy-from", str(self.trusted))
        self.assertEqual(result.returncode, 2, output(result))
        self.assertEqual(targeted["scope"], "targeted")
        self.assertEqual(targeted["base"], "main")
        self.assertEqual(targeted["decision"], "error")
        message = "a targeted burn-down needs a full trusted check of a clean commit"
        self.assertEqual(targeted["error"], message)
        self.assertIn(message, result.stderr)

        full = self.check_trusted(0)
        self.assertEqual(full["scope"], "full")
        self.assertEqual(full["decision"], "accepted_with_exceptions")
        self.assertEqual(full["target_stage"], "documentation")

    def test_candidate_deleting_earlier_debt_cannot_choose_a_later_target(self):
        self.add_file(COMMENTS, self.comments_header)
        self.replace_source(SOURCE.replace("# A stale observation.\n", ""), target="configuration")
        document = self.check_trusted(1)
        self.assertEqual(document["decision"], "blocked")
        self.assertEqual(document["active_stage"], "documentation")
        self.assertIn("follows active stage", document["blocked_reason"])

    def test_a_new_later_finding_is_rejected_while_earlier_stage_is_active(self):
        self.replace_source(SOURCE.replace("FIRST_OPTION", "SECOND_OPTION"), target="documentation")
        document = self.check_trusted(1)
        self.assertEqual(document["decision"], "rejected")
        self.assertEqual(document["active_stage"], "documentation")
        environment = next(row for row in document["checks"] if row["id"] == "environment")
        self.assertFalse(environment["satisfied"])
        self.assertTrue(environment["stage_enforced"])
        self.assertTrue(environment["findings"][0]["blocking"])

    def test_prune_tightens_side_effects_even_outside_the_target_stage(self):
        self.add_file("a.py", EMPTY_SOURCE)
        result = self.run_qg("check", "--json", "--prune", "all")
        self.assertEqual(result.returncode, 0, output(result))
        self.assertTrue(self.parse_json(result)["prune"]["performed"])
        self.replace_source(EMPTY_SOURCE, target="documentation")
        document = self.check_trusted(0)
        self.assertEqual(document["decision"], "accepted")
        self.assertEqual(document["target_stage"], "documentation")
        self.assertIsNone(document["active_stage"])
        self.assertEqual(self.parse_json(self.run_qg("worklist", "--json"))["rows"], [])
        human = self.run_qg("worklist")
        self.assertEqual(human.returncode, 0, output(human))
        self.assertIn("active stage: none", human.stdout)
        self.assertIn("active stage: none", self.run_qg("debt").stdout)

    def test_protected_stage_order_cannot_be_changed_by_a_candidate(self):
        self.write_config((STAGED_CONFIG).replace('name = "documentation"', 'name = "later"'))
        self.commit_all("Change established order")
        document = self.check_trusted(1)
        self.assertEqual(document["decision"], "blocked")
        status = next(row for row in document["trust"]["protected"] if row["path"] == "quality-gate.toml")
        self.assertEqual(status["status"], "blocked")

    def test_stage_exception_reopens_on_expiry_and_cannot_be_self_granted(self):
        text = (
            STAGED_CONFIG + "\n[[stage_exceptions]]\ncheck = \"comments\"\n"
            f'subject = "{self.subjects["comments"]}"\n'
            'reason = "Waiting for an upstream change"\nexpires = 2099-12-31\n'
        )
        self.write_config(text)
        self.commit_all("Explicit bounded stage exception")
        self.assertEqual(self.check_trusted(1)["decision"], "blocked")
        document = self.check_trusted(0, "--allow-protected", "quality-gate.toml")
        self.assertEqual(document["active_stage"], "configuration")
        self.trusted = self.trusted_directory("HEAD", name="trusted-exception")
        self.replace_source(SOURCE + "\n", target="configuration")
        accepted = self.check_trusted(0)
        self.assertEqual(accepted["active_stage"], "configuration")
        with mock.patch.object(stages, "today", return_value=stages.date(2100, 1, 1)):
            blocked = self.check_trusted(1)
            debt = self.parse_json(self.run_qg("debt", "--json"))
        self.assertEqual(blocked["active_stage"], "documentation")
        self.assertEqual(blocked["decision"], "blocked")
        self.assertEqual(debt["active_stage"], "documentation")

    def test_ordinary_changes_keep_the_ratchet_and_can_improve_later_stages(self):
        self.replace_source(SOURCE.replace("os.getenv('FIRST_OPTION')", "'default'"))
        accepted = self.check_trusted(0)
        self.assertEqual(accepted["active_stage"], "documentation")
        self.assertNotIn("target_stage", accepted)
        self.replace_source(SOURCE.replace("FIRST_OPTION", "SECOND_OPTION"))
        self.assertEqual(self.check_trusted(1)["decision"], "rejected")

    def test_unsupported_target_cannot_be_used_for_trusted_admission(self):
        self.replace_source(EMPTY_SOURCE, target="absent")
        document = self.check_trusted(1)
        self.assertIn("absent from the trusted policy", document["blocked_reason"])
        self.assertEqual(document["decision"], "blocked")

    def test_invalid_stage_declarations_are_configuration_errors(self):
        examples = (
            ("documentation", "Documentation", "lowercase stage name"),
            ('name = "configuration"', 'name = "documentation"', "expected a unique stage name"),
            ('checks = ["comments"]', "checks = []", "at least one check"),
            ('checks = ["environment"]', 'checks = ["comments"]', "unique staged check"),
            ('baseline = "comments.toml"', "", "threshold and baseline"),
            ('checks = ["environment"]', 'checks = ["unknown"]', "configured check"),
        )
        for old, new, expected in examples:
            with self.subTest(expected=expected):
                self.write_config(STAGED_CONFIG.replace(old, new))
                result = self.run_qg("debt", "--json")
                self.assertEqual(result.returncode, 2, output(result))
                self.assertIn(expected, output(result))

    def test_stale_trust_root_cannot_supply_the_active_stage(self):
        self.add_file(COMMENTS, self.comments_header)
        self.replace_source(SOURCE.replace("# A stale observation.\n", ""))
        self.replace_source(EMPTY_SOURCE, target="documentation")
        document = self.check_trusted(1)
        self.assertIn("differs from the candidate's first parent", document["blocked_reason"])

    def test_commit_target_remains_bound_to_the_queried_commit(self):
        self.replace_source(EMPTY_SOURCE, target="documentation")
        revision = self.git("rev-parse", "HEAD").stdout.strip()
        self.replace_source(SOURCE, target="configuration")
        self.assertEqual(stages.target_from_commit(self.repo, revision), "documentation")

    def test_two_stage_trailers_are_refused(self):
        self.add_file("a.py", EMPTY_SOURCE)
        self.commit_all(
            "Change fixture source\n\n"
            "Quality-Gate-Stage: documentation\n"
            "Quality-Gate-Stage: configuration"
        )
        report = self.check_trusted(2)
        self.assertEqual(report["decision"], "error")
        self.assertIn("expected at most one Quality-Gate-Stage trailer", report["error"])

    def test_earlier_target_when_no_stage_is_active_is_blocked(self):
        self.add_file("a.py", EMPTY_SOURCE)
        pruned = self.run_qg("check", "--json", "--prune", "all")
        self.assertEqual(pruned.returncode, 0, output(pruned))
        self.commit_all("Clear stage debt")
        self.trusted = self.trusted_directory("HEAD", name="trusted-clear")
        clear = self.parse_json(self.run_qg("debt", "--json"))
        self.assertIsNone(clear["active_stage"])
        self.replace_source(EMPTY_SOURCE + "\n", target="documentation")
        self.assertIn("no active stage", self.check_trusted(1)["blocked_reason"])

    def test_computed_environment_operations_do_not_share_debt(self):
        computed = SOURCE.replace("'FIRST_OPTION'", "choose_key()")
        self.replace_source(computed)
        measured = self.parse_json(self.run_qg("check", "--json", "--only", "environment"))
        row = next(check for check in measured["checks"] if check["id"] == "environment")
        self.add_file(ENVIRONMENT, self.environment_header + reasoned_entry(row["findings"][0]["subject"], 1))
        self.commit_all("Seed exact computed operation")
        self.trusted = self.trusted_directory("HEAD", name="trusted-computed")
        self.replace_source(computed.replace("choose_key()", "compute_other_key()"))
        document = self.check_trusted(1)
        self.assertEqual(document["decision"], "rejected")

    def test_comment_debt_uses_the_complete_comment_beyond_diagnostic_prefix(self):
        common = "# " + "x" * 60
        self.replace_source(SOURCE.replace("# A stale observation.", common + "old"))
        measured = self.parse_json(self.run_qg("check", "--json", "--only", "comments"))
        row = next(check for check in measured["checks"] if check["id"] == "comments")
        self.add_file(COMMENTS, self.comments_header + reasoned_entry(row["findings"][0]["subject"], 1))
        self.commit_all("Seed complete comment bytes")
        self.trusted = self.trusted_directory("HEAD", name="trusted-comment")
        self.replace_source(SOURCE.replace("# A stale observation.", common + "new"))
        document = self.check_trusted(1)
        self.assertEqual(document["decision"], "rejected")

    def test_target_refusal_depends_on_the_order_of_status_rows(self):
        from quality_gate.policy import Stage

        rows = stages.statuses(
            (Stage("first", ("one",)), Stage("second", ("two",))), {"one": 1}, set(),
        )
        self.assertIsNone(stages.target_refusal(rows, "first"))
        self.assertIn("follows active stage", stages.target_refusal(rows, "second"))


    def test_stage_row_reads_ordered_members_and_stage_check_refuses_changed_scope(self):
        from dataclasses import replace
        from types import SimpleNamespace

        from quality_gate import policy

        parsed = policy._stage_row(
            {"name": "configuration", "checks": ["environment", "comments"]},
            self.config_path, "stages[0]",
        )
        self.assertEqual(parsed.checks, ("environment", "comments"))
        check = load_config(self.repo).checks["environment"]
        changed = replace(check, spec=SimpleNamespace(scope="changed"))
        with self.assertRaisesRegex(policy.ConfigError, "tree-scoped ratchet"):
            policy._stage_check(self.config_path, "stages[0].checks", changed)

    def test_stage_can_name_the_configured_module_contract_builtin(self):
        from quality_gate import policy

        parsed = policy._parse_stages(
            {"stages": [{"name": "interfaces", "checks": ["module-contracts"]}]},
            self.config_path, {}, True,
        )
        self.assertEqual(parsed[0].checks, ("module-contracts",))
