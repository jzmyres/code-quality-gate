"""Exercise the documents check across all pages, folder bounds, file reads and guidance."""
from __future__ import annotations

import unittest
from typing import override

from support import PARTIAL_EXIT, FixtureCase, output, report_rows, report_text

__all__ = ()

_MINIMAL_POLICY = "schema = 2\n"
_PYTHON_POLICY = """\
schema = 2

[api_shape]
error_root = "app.AppError"

[checks.tests]
adapter = "tests"

[checks.tests.python]
run = ["{python}", "-m", "unittest", "discover", "-s", "tests"]
"""
_GUIDANCE_STEPS = (
    "documents: Keep at most three: README.md, AGENTS.md, DESIGN.md.",
    "What agents decided or learned: at most three short files in agent/.",
    "Go through each flagged file once. For each statement, take the first line that fits:",
    "the code, --help or an error message already says it: drop it.",
    "it is no longer true: drop it.",
    "it says what must always hold: one sentence in DESIGN.md.",
    "it is a rule for agents: one sentence in AGENTS.md.",
    "it is a decision with its reason, or a trap that nothing prevents yet: one entry in agent/.",
    "a user needs it to install or start: README.md.",
    "a user needs it while using the program: its --help or error message.",
    "it says why, when or how fast something was: drop it; Git keeps the history.",
    "Moving the text into a new page, a comment, a docstring or another file type.",
    "Splitting or renaming a page to get under a bound.",
    "Shortening by joining lines: words count.",
)
_DELETE_STEP = "Delete the file and every mention of it in one commit; Git keeps the old text."


def _words(count: int) -> str:
    return " ".join(f"term{index}" for index in range(count)) + "\n"


class DocumentStandardTests(FixtureCase):
    """Run the real CLI against disposable repositories with the standard profile."""

    enforce_profile = True

    @override
    def setUp(self) -> None:
        super().setUp()
        (self.repo / "a.py").unlink()
        (self.repo / "README.md").unlink()
        self.write_config(_MINIMAL_POLICY)

    def run_docs(self) -> tuple[int, str, dict[str, object]]:
        """Run the documents check and return exit code, stderr and its check JSON row."""
        result, document = self.run_json("--only", "documents", env=self.default_tool_env())
        return result.returncode, result.stderr, self.check_by_id(document, "documents")

    def assert_guidance_once(self, stderr: str, *, include_delete: bool) -> None:
        """Require the cleanup text once, with step 2 present only when a file must go."""
        for line in _GUIDANCE_STEPS:
            self.assertIn(line, stderr)
        self.assertEqual(stderr.count(_GUIDANCE_STEPS[0]), 1, stderr)
        if include_delete:
            self.assertIn(_DELETE_STEP, stderr)
        else:
            self.assertNotIn(_DELETE_STEP, stderr)

    def test_allowed_pages_legal_files_and_three_agent_files_pass_with_totals(self) -> None:
        """Accept the three pages at their bounds, legal files, and three bounded agent notes."""
        self.add_file("README.md", _words(1000))
        self.add_file("DESIGN.md", _words(1000))
        self.add_file("AGENTS.md", _words(2000))
        self.add_file("LICENSE", "licence text\n")
        self.add_file("LICENCE", "licence text\n")
        self.add_file("COPYING", "copying text\n")
        self.add_file("NOTICE.txt", "notice text\n")
        for name in ("decisions.md", "traps.md", "notes.md"):
            self.add_file(f"agent/{name}", _words(1000))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual(check["outcome"], "pass")
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertIn("10 documents, 7008 words", stderr)
        measurement = check["measurement"]
        assert isinstance(measurement, dict)
        self.assertEqual((measurement["documents"], measurement["words"]), (10, 7008))

    def test_missing_agent_folder_passes(self) -> None:
        """Accept a repository with only a short README and no agent folder."""
        self.add_file("README.md", "One short page.\n")
        result, document = self.run_json(env=self.default_tool_env())
        code, stderr = result.returncode, result.stderr
        self.assertEqual(code, 0, stderr)
        self.assertEqual(document["decision"], "accepted")
        self.assertIn("1 document, 3 words", stderr)

    def test_extra_documents_and_single_program_pages_fail_with_guidance(self) -> None:
        """Flag disallowed docs, single-program agent pages and links with rename or merge advice."""
        self.add_file("README.md", "one two\n")
        self.add_file("docs/guide.md", "alpha beta gamma\n")
        self.add_file("docs/README.md", "nested readme\n")
        self.add_file("readme.md", "wrong case\n")
        self.add_file("README.txt", "wrong suffix\n")
        self.add_file("CLAUDE.md", "claude rules\n")
        self.add_file("GEMINI.md", "gemini rules\n")
        result, document = self.run_json(env=self.default_tool_env())
        code, stderr = result.returncode, result.stderr
        self.assertEqual(code, 1, stderr)
        check = self.check_by_id(document, "documents")
        self.assertIn("7 documents, 15 words", stderr)
        by_subject = {
            str(row["subject"]): report_text(row, "message") for row in report_rows(check, "findings")
        }
        self.assertEqual(set(by_subject), {
            "docs/guide.md", "docs/README.md", "readme.md", "README.txt", "CLAUDE.md", "GEMINI.md",
        })
        self.assertIn("3 words", by_subject["docs/guide.md"])
        self.assertIn("rename it to AGENTS.md", by_subject["CLAUDE.md"])
        self.assertIn("rename it to AGENTS.md", by_subject["GEMINI.md"])
        self.assert_guidance_once(stderr, include_delete=True)
        self.assertLess(stderr.index("docs/guide.md"), stderr.index(_GUIDANCE_STEPS[0]))

    def test_program_specific_pages_cannot_hide_in_the_agent_folder_or_behind_a_read(self) -> None:
        """Enforce one agent page even when production reads the old name."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("CLAUDE.md", "old rules\n")
        self.add_file("agent/GEMINI.md", "other rules\n")
        self.add_file("app.py", "class AppError(Exception):\n    pass\nopen('CLAUDE.md').read()\n")
        result, document = self.run_json(env=self.default_tool_env())
        self.assertIn("rename it to AGENTS.md", result.stderr)
        check = self.check_by_id(document, "documents")
        self.assertEqual({row["subject"] for row in report_rows(check, "findings")}, {
            "CLAUDE.md", "agent/GEMINI.md",
        })

    def test_links_count_once_and_agent_link_asks_to_merge(self) -> None:
        """Flag CLAUDE.md symlink to AGENTS.md, ask to merge, and count the target words once."""
        self.add_file("AGENTS.md", "one two three four\n")
        (self.repo / "CLAUDE.md").symlink_to("AGENTS.md")
        (self.repo / "GEMINI.md").symlink_to("missing.md")
        outside = self.base / "outside.md"
        outside.write_text("outside secret\n", encoding="utf-8")
        (self.repo / "CODEX.md").symlink_to(outside)
        self.add_file("docs/bad.md", b"\xff\xfe\n")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        by_subject = {
            str(row["subject"]): report_text(row, "message") for row in report_rows(check, "findings")
        }
        self.assertIn("link to AGENTS.md, 4 words", by_subject["CLAUDE.md"])
        self.assertIn("merge it into AGENTS.md", by_subject["CLAUDE.md"])
        self.assertIn("target missing", by_subject["GEMINI.md"])
        self.assertIn("merge it into AGENTS.md", by_subject["GEMINI.md"])
        self.assertIn("outside repository", by_subject["CODEX.md"])
        self.assertIn("not UTF-8", by_subject["docs/bad.md"])
        measurement = check["measurement"]
        assert isinstance(measurement, dict)
        self.assertEqual((measurement["documents"], measurement["words"]), (4, 4))
        self.assertIn("not measured", stderr)

    def test_word_bounds_count_words_and_code_blocks_without_delete_step(self) -> None:
        """Fail single-line and code-block bloat with removal counts and no deletion step."""
        self.add_file("README.md", _words(1001))
        self.add_file("DESIGN.md", "```\n" + _words(1003) + "```\n")
        self.add_file("AGENTS.md", _words(2001))
        self.add_file("agent/notes.md", _words(1002))
        result, document = self.run_json(env=self.default_tool_env())
        code, stderr = result.returncode, result.stderr
        self.assertEqual(code, 1, stderr)
        check = self.check_by_id(document, "documents")
        by_subject = {str(row["subject"]): row for row in report_rows(check, "findings")}
        self.assertEqual(set(by_subject), {"README.md", "DESIGN.md", "AGENTS.md", "agent/notes.md"})
        self.assertEqual(
            (by_subject["README.md"]["value"], by_subject["README.md"]["threshold"]), (1001, 1000),
        )
        self.assertIn("remove 1 word", report_text(by_subject["README.md"], "message"))
        self.assertEqual(
            (by_subject["DESIGN.md"]["value"], by_subject["DESIGN.md"]["threshold"]), (1005, 1000),
        )
        self.assertIn("remove 5 words", report_text(by_subject["DESIGN.md"], "message"))
        self.assertEqual(
            (by_subject["AGENTS.md"]["value"], by_subject["AGENTS.md"]["threshold"]), (2001, 2000),
        )
        self.assertIn("remove 1 word", report_text(by_subject["AGENTS.md"], "message"))
        self.assertEqual(
            (by_subject["agent/notes.md"]["value"], by_subject["agent/notes.md"]["threshold"]), (1002, 1000),
        )
        self.assert_guidance_once(stderr, include_delete=False)
        self.assertIn("4 documents, 5009 words", stderr)

    def test_agent_folder_rejects_fourth_file_folders_and_other_files(self) -> None:
        """Fail a fourth markdown file, nested or empty folders, and non-markdown entries in agent/."""
        self.write_config(_PYTHON_POLICY)
        for name in ("a.md", "b.md", "c.md", "d.md"):
            self.add_file(f"agent/{name}", f"{name}\n")
        self.add_file("agent/sub/nested.md", "nested\n")
        (self.repo / "agent" / "empty").mkdir()
        self.add_file("agent/data.json", "{}\n")
        self.add_file("agent/notes.txt", "plain\n")
        self.add_file("agent/script.md", "#!/usr/bin/env python3\nprint(1)\n")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        by_subject = {str(row["subject"]): row for row in report_rows(check, "findings")}
        self.assertEqual(
            set(by_subject),
            {
                "agent/d.md", "agent/sub", "agent/empty", "agent/data.json",
                "agent/notes.txt", "agent/script.md",
            },
        )
        self.assertEqual((by_subject["agent/d.md"]["value"], by_subject["agent/d.md"]["threshold"]), (4, 3))
        self.assert_guidance_once(stderr, include_delete=True)

    def test_agent_symlink_is_rejected(self) -> None:
        """Fail when top-level agent is a symlink instead of a folder."""
        target = self.base / "real-agent"
        target.mkdir()
        (target / "a.md").write_text("note\n", encoding="utf-8")
        (self.repo / "agent").symlink_to(target)
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["agent"])

    def test_tex_pdfs_and_fixtures_are_never_findings(self) -> None:
        """Exclude TeX sources, PDFs and test fixtures from documents and findings."""
        self.add_file("paper.tex", "\\documentclass{article}\nHello.\n")
        self.add_file("style.sty", "\\ProvidesPackage{demo}\n")
        self.add_file("refs.bib", "@article{key, title={Title}}\n")
        self.add_file("paper.pdf", b"%PDF-1.4\n\x00\n")
        self.add_file("tests/notes.md", "fixture text\n")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual(report_rows(check, "findings"), [])
        self.assertIn("0 documents, 0 words", stderr)

    def test_python_reads_excuse_files_while_writes_mentions_and_open_names_do_not(self) -> None:
        """Excuse only concrete Python reads; scope computed reads to their folder."""
        self.write_config(_PYTHON_POLICY)
        for name in (
            "a.md", "b.md", "c.md", "d.md", "e.md", "f.md", "g.md", "h.md",
            "i.md", "j.md", "k.md", "dyn.md", "glob.md",
        ):
            self.add_file(f"prompts/{name}", f"prompt {name}\n")
        self.add_file("templates/tpl.md", "template\n")
        self.add_file("docs/write.md", "write\n")
        self.add_file("docs/append.md", "append\n")
        self.add_file("docs/excl.md", "excl\n")
        self.add_file("docs/wplus.md", "wplus\n")
        self.add_file("docs/oswrite.md", "oswrite\n")
        self.add_file("docs/writetext.md", "writetext\n")
        self.add_file("docs/writebytes.md", "writebytes\n")
        self.add_file("docs/mention.md", "mention\n")
        self.add_file("docs/unknown.md", "unknown\n")
        self.add_file("docs/unknown_mode.md", "unknown mode\n")
        self.add_file("docs/test_read.md", "test read\n")
        self.add_file("app/__init__.py", "")
        self.add_file("app/loader.py", (
            "import os\n"
            "from pathlib import Path\n"
            "NAME = 'h'\n"
            "FILES = {'k': 'prompts/k.md'}\n"
            "class AppError(Exception):\n    pass\n"
            "def load_all(root: Path, name: str, mode: str) -> None:\n"
            "    open('prompts/a.md').read()\n"
            "    open('prompts/b.md', 'r').read()\n"
            "    Path('prompts', 'c.md').read_text()\n"
            "    (Path(__file__).resolve().parent.parent / 'prompts' / 'd.md').read_text()\n"
            "    Path('prompts').joinpath('e.md').read_bytes()\n"
            "    os.open('prompts/f.md', os.O_RDONLY)\n"
            "    Path(os.path.join('prompts', 'g.md')).open().read()\n"
            "    open(f'prompts/{NAME}.md').read()\n"
            "    Path('prompts/x').with_name('i.md').read_text()\n"
            "    Path('prompts/sub/x').parent.parent.joinpath('j.md').read_text()\n"
            "    Path(FILES['k']).read_text()\n"
            "    open('templates/{}.md'.format('tpl')).read()\n"
            "    (root / 'prompts' / f'{name}.md').read_text()\n"
            "    for item in Path('prompts').glob('g*.md'):\n"
            "        item.read_text()\n"
            "    open('docs/write.md', 'w')\n"
            "    open('docs/append.md', 'a')\n"
            "    open('docs/excl.md', 'x')\n"
            "    open('docs/wplus.md', 'w+')\n"
            "    os.open('docs/oswrite.md', os.O_WRONLY | os.O_CREAT)\n"
            "    Path('docs/writetext.md').write_text('x')\n"
            "    Path('docs/writebytes.md').write_bytes(b'x')\n"
            "    _mention = 'docs/mention.md'\n"
            "    open(name).read()\n"
            "    open(f'{name}.md').read()\n"
            "    open('docs/unknown_mode.md', mode).read()\n"
        ))
        self.add_file("tests/test_loader.py", "open('docs/test_read.md').read()\n")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        subjects = {str(row["subject"]) for row in report_rows(check, "findings")}
        self.assertEqual(subjects, {
            "docs/write.md", "docs/append.md", "docs/excl.md", "docs/wplus.md",
            "docs/oswrite.md", "docs/writetext.md", "docs/writebytes.md",
            "docs/mention.md", "docs/unknown.md", "docs/unknown_mode.md", "docs/test_read.md",
        })
        self.assertIn("prompts/dyn.md (computed read at app/loader.py:20)", stderr)
        self.assertIn("prompts/glob.md (computed read at app/loader.py:20)", stderr)
        self.assertNotIn("prompts/a.md", stderr)
        self.assertNotIn("prompts/j.md", stderr)
        self.assertNotIn("templates/tpl.md", stderr)

    def test_elisp_and_shell_reads_excuse_files_and_report_computed_places(self) -> None:
        """Respect Emacs Lisp and Bash reads while rejecting writes, mentions and open names."""
        self.write_config(
            _PYTHON_POLICY
            + '\n[checks.elisp-tests]\nadapter = "tests"\n'
            + '[checks.elisp-tests.lisp]\nsuite = "tests/suite.el"\n'
        )
        self.add_file("tests/suite.el", "(require 'ert)\n")
        self.add_file("prompts/el1.md", "el1\n")
        self.add_file("prompts/el2.md", "el2\n")
        self.add_file("prompts/el3.md", "el3\n")
        self.add_file("prompts/el4.md", "el4\n")
        self.add_file("el_prompts/el_dyn.md", "el dyn\n")
        self.add_file("prompts/sh1.md", "sh1\n")
        self.add_file("prompts/sh2.md", "sh2\n")
        self.add_file("sh_prompts/sh_dyn.md", "sh dyn\n")
        self.add_file("docs/el_write.md", "w\n")
        self.add_file("docs/el_mention.md", "m\n")
        self.add_file("docs/sh_write.md", "w\n")
        self.add_file("docs/sh_mention.md", "m\n")
        self.add_file("docs/open_name.md", "open\n")
        self.add_file("reader.el", (
            '(insert-file-contents "prompts/el1.md")\n'
            '(find-file-noselect (expand-file-name "el2.md" "prompts"))\n'
            '(let ((dir (file-name-directory (or load-file-name buffer-file-name))))\n'
            '  (insert-file-contents-literally (file-name-concat dir "prompts" "el3.md")))\n'
            '(let ((target (concat "prompts/" "el4.md")))\n'
            '  (insert-file-contents target))\n'
            '(defun load-el (root name)\n'
            '  (insert-file-contents (expand-file-name name (expand-file-name "el_prompts" root)))\n'
            '  (insert-file-contents name)\n'
            '  (insert-file-contents (concat name ".md")))\n'
            '(write-region "x" nil "docs/el_write.md")\n'
            '(message "docs/el_mention.md")\n'
        ))
        self.add_file("reader.sh", (
            "#!/bin/bash\n"
            "cat prompts/sh1.md\n"
            "read -r line < prompts/sh2.md\n"
            'cat "sh_prompts/${name}.md"\n'
            'cat "$any_path"\n'
            "echo hi > docs/sh_write.md\n"
            "echo docs/sh_mention.md\n"
            "cat <<EOF\n"
            "heredoc\n"
            "EOF\n"
            'cat <<< "herestring"\n'
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        subjects = {str(row["subject"]) for row in report_rows(check, "findings")}
        self.assertEqual(subjects, {
            "docs/el_write.md", "docs/el_mention.md", "docs/sh_write.md",
            "docs/sh_mention.md", "docs/open_name.md",
        })
        self.assertIn("el_prompts/el_dyn.md (computed read at reader.el:8)", stderr)
        self.assertIn("sh_prompts/sh_dyn.md (computed read at reader.sh:4)", stderr)

    def test_helper_arguments_prove_literal_and_computed_reads(self) -> None:
        """Follow file operands through a helper without treating its other arguments as reads."""
        self.write_config(_PYTHON_POLICY)
        for name in ("fixed", "dynamic", "other"):
            self.add_file(f"templates/{name}.md", "render me\n")
        self.add_file("label.md", "a label\n")
        self.add_file("written.md", "an output\n")
        self.add_file("loader.py", (
            "def load(source, description):\n"
            "    return source.read_text(encoding='utf-8')\n"
            "def save(destination):\n"
            "    destination.write_text('updated')\n"
        ))
        self.add_file("app.py", (
            "from pathlib import Path\n"
            "from loader import load as render, save\n"
            "class AppError(Exception):\n    pass\n"
            "folder = Path(__file__).resolve().parent / 'templates'\n"
            "def show(name):\n"
            "    render(folder / f'{name}.md', 'label.md')\n"
            "    render(description='fixed', source=folder / 'fixed.md')\n"
            "    save(Path('written.md'))\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        subjects = {row["subject"] for row in report_rows(check, "findings")}
        self.assertEqual(subjects, {"label.md", "written.md"})
        self.assertIn("templates/dynamic.md (computed read at app.py:7)", stderr)
        self.assertIn("templates/other.md (computed read at app.py:7)", stderr)
        self.assertNotIn("templates/fixed.md", stderr)

    def test_only_reachable_names_are_excluded_from_documents(self) -> None:
        """Keep glob character classes, directory depth, and the last binding at the read."""
        self.write_config(_PYTHON_POLICY)
        for name in ("a", "c", "sub/a", "sub/deep/note", "unused", "selected", "sub/item"):
            self.add_file(f"templates/{name}.md", "example\n")
        self.add_file("app.py", (
            "from pathlib import Path\n"
            "class AppError(Exception):\n    pass\n"
            "folder = Path('templates')\n"
            "for path in folder.glob('[ab].md'):\n"
            "    path.read_text()\n"
            "for path in folder.rglob('note.md'):\n"
            "    path.read_bytes()\n"
            "entry = folder / 'unused.md'\n"
            "entry = folder / 'selected.md'\n"
            "entry.read_text()\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual({row["subject"] for row in report_rows(check, "findings")}, {
            "templates/c.md", "templates/sub/a.md", "templates/unused.md", "templates/sub/item.md",
        })
        self.assertIn("templates/a.md (computed read at app.py:6)", stderr)
        self.assertIn("templates/sub/deep/note.md (computed read at app.py:8)", stderr)

    def test_agent_violations_do_not_hide_documents_from_totals(self) -> None:
        """Include documents inside rejected folders and reject links to directories."""
        self.add_file("agent/deep/guide.md", "one two\n")
        self.add_file("agent/extra.org", "three\n")
        (self.repo / "agent/alias.md").symlink_to("deep")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertIn("2 documents, 3 words", stderr)
        self.assertEqual({row["subject"] for row in report_rows(check, "findings")}, {
            "agent/deep", "agent/extra.org", "agent/alias.md",
        })

    def test_shell_and_lisp_reads_follow_known_command_and_directory_forms(self) -> None:
        """Resolve wrapped cat, quoted paths and the source directory of a Lisp program."""
        self.write_config(
            _PYTHON_POLICY
            + '\n[checks.elisp-tests]\nadapter = "tests"\n'
            + '[checks.elisp-tests.lisp]\nsuite = "tests/suite.el"\n'
        )
        self.add_file("tests/suite.el", "(require 'ert)\n")
        self.add_file("scripts/item.md", "read me\n")
        self.add_file("scripts/loader.el", (
            '(insert-file-contents (concat (file-name-directory load-file-name) "item.md"))\n'
        ))
        self.add_file("plain.md", "also read\n")
        self.add_file("still.md", "only a mention\n")
        self.add_file("read.sh", (
            "#!/bin/bash\n"
            "command /bin/cat -n -- 'plain.md'\n"
            "echo still.md\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["still.md"])

    def test_standard_prints_documents_guidance_verbatim(self) -> None:
        """Print the full documents cleanup guidance in standard output."""
        result = self.run_qg("standard")
        self.assertEqual(result.returncode, 0, output(result))
        self.assert_guidance_once(result.stdout, include_delete=True)
        self.assertIn("documents: measures documents/extra-document, documents/word-bound, ", result.stdout)
        self.assertIn("README.md 1,000, DESIGN.md 1,000, AGENTS.md 2,000", result.stdout)

    def test_preflight_judges_whole_tree_and_cleanup_passes(self) -> None:
        """Fail preflight on an untouched forbidden doc and pass once the printed steps are followed."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("README.md", "# App\n")
        self.add_file("docs/rules.md", "The program must reject negative inputs.\n")
        self.add_file("app.py", "class AppError(Exception):\n    pass\n")
        self.add_file("tests/test_app.py", (
            "import unittest\nclass Ok(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(1, 1)\n"
        ))
        self.commit_all("initial")
        base = self.git("rev-parse", "HEAD").stdout.strip()
        self.add_file("app.py", "class AppError(Exception):\n    pass\n\ndef value() -> int:\n    return 1\n")
        preflight, document = self.run_json(
            "--preflight", "--diff-base", base, env=self.default_tool_env(),
        )
        self.assertEqual(preflight.returncode, 1, output(preflight))
        self.assertIn("docs/rules.md", preflight.stderr)
        self.assert_guidance_once(preflight.stderr, include_delete=True)
        self.assertEqual(document["decision"], "rejected")
        self.add_file("DESIGN.md", "The program must reject negative inputs.\n")
        (self.repo / "docs/rules.md").unlink()
        (self.repo / "docs").rmdir()
        code, stderr, check = self.run_docs()
        self.assertEqual(code, PARTIAL_EXIT, stderr)
        self.assertEqual(check["outcome"], "pass")
        self.assertIn("2 documents, 8 words", stderr)

    def test_documents_prints_guidance_even_when_unused_fills_fix_first(self) -> None:
        """Show the documents guidance block once even when earlier items fill fix first."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("docs/extra.md", "extra\n")
        self.add_file("app.py", (
            "class AppError(Exception):\n    pass\n"
            "def first():\n    return 1\n"
            "def second():\n    return 2\n"
            "def third():\n    return 3\n"
        ))
        self.add_file("tests/test_app.py", (
            "import unittest\nclass Ok(unittest.TestCase):\n"
            "    def test_ok(self):\n        self.assertEqual(1, 1)\n"
        ))
        self.commit_all("unused and doc")
        result = self.run_qg("check", "--only", "unused", "documents", env=self.default_tool_env())
        self.assertEqual(result.returncode, 1, output(result))
        self.assert_guidance_once(result.stderr, include_delete=True)

    def test_python_globs_iterdir_ancestors_and_path_edge_cases(self) -> None:
        """Cover globs, iterdir, ancestors, os.open(0), format, walrus, and non-matching reads."""
        self.write_config(_PYTHON_POLICY)
        for name in ("zero.md", "anc.md", "fmt.md", "joined.md", "named.md", "pick_a.md", "plain.md"):
            self.add_file(f"prompts/{name}", f"prompt {name}\n")
        self.add_file("prompts/sub/deep.md", "deep\n")
        self.add_file("docs/abs.md", "abs\n")
        self.add_file("docs/esc.md", "esc\n")
        self.add_file("docs/unmatched.md", "nope\n")
        self.add_file("prompts/other.txt", "txt\n")
        self.add_file("app/__init__.py", "")
        self.add_file("app/extra.py", (
            "import os\nfrom pathlib import Path\n"
            "class AppError(Exception):\n    pass\n"
            "def f(root: Path, name: str) -> None:\n"
            "    os.open('prompts/zero.md', 0)\n"
            "    (Path(__file__).parents[0].parent / 'prompts' / 'anc.md').read_text()\n"
            "    open('prompts/{}.md'.format('fmt')).read()\n"
            "    open(Path('prompts').joinpath('joined.md')).read()\n"
            "    if (chosen := Path('prompts/named.md')):\n"
            "        chosen.read_text()\n"
            "    for item in Path('prompts').glob('pick_[ab].md'):\n"
            "        item.read_text()\n"
            "    for item in Path('prompts/sub').rglob('*.md'):\n"
            "        item.read_text()\n"
            "    for item in Path('prompts').iterdir():\n"
            "        item.read_text()\n"
            "    open('/tmp/abs.md').read()\n"
            "    open('../esc.md').read()\n"
            "    (Path('prompts') / 'plain.md').read_text()\n"
            "    (root / 'prompts' / 'sub' / name).parent.joinpath('x.md').read_text()\n"
            "    (Path('prompts') / name / 'never.md').read_text()\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        subjects = {str(row["subject"]) for row in report_rows(check, "findings")}
        self.assertEqual(subjects, {"docs/abs.md", "docs/esc.md", "docs/unmatched.md"})
        self.assertIn("prompts/pick_a.md (computed read at app/extra.py:13)", stderr)
        self.assertIn("prompts/sub/deep.md (computed read at app/extra.py:15)", stderr)
        self.assertNotIn("prompts/zero.md", stderr)
        self.assertNotIn("prompts/anc.md", stderr)
        self.assertNotIn("prompts/fmt.md", stderr)
        self.assertNotIn("prompts/joined.md", stderr)
        self.assertNotIn("prompts/named.md", stderr)
        self.assertNotIn("prompts/plain.md", stderr)

    def test_shell_copy_reads_sources_and_leaves_destinations_measured(self) -> None:
        """Treat a template installed for a program as input, keeping its output subject to the rule."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("instructions.md", "input\n")
        self.add_file("form.md", "fixed input\n")
        self.add_file("published.md", "output\n")
        self.add_file("install.sh", (
            "#!/bin/bash\n"
            'cp -- "$templates/instructions.md" published.md\n'
            "cp form.md published.md\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["published.md"])
        self.assertIn("instructions.md (computed read at install.sh:2)", stderr)

    def test_copy_to_directory_reads_all_sources(self) -> None:
        """Keep the target of a copy out of its input paths."""
        self.write_config(_PYTHON_POLICY)
        for name in ("first", "second", "other", "unused"):
            self.add_file(f"{name}.md", "text\n")
        self.add_file("copy.sh", (
            "#!/bin/bash\n"
            "cp -t output first.md second.md\n"
            "cp --target-directory=output other.md\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["unused.md"])

    def test_shell_globs_need_an_unquoted_pattern_in_a_read(self) -> None:
        """A quoted wildcard and a command lookup cannot read the files they mention."""
        self.write_config(_PYTHON_POLICY)
        for name in ("inputs/a.md", "inputs/sub/a.md", "quoted/a.md", "lookup.md"):
            self.add_file(name, "text\n")
        self.add_file("reader.sh", (
            "#!/bin/bash\n"
            "cat inputs/*.md\n"
            "cat 'quoted/*.md'\n"
            "command -v cat lookup.md\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual({row["subject"] for row in report_rows(check, "findings")}, {
            "inputs/sub/a.md", "quoted/a.md", "lookup.md",
        })
        self.assertIn("inputs/a.md (computed read at reader.sh:2)", stderr)

    def test_reassigned_write_mode_does_not_prove_an_input(self) -> None:
        """An old read mode cannot turn a later write into a read."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("written.md", "text\n")
        self.add_file("app.py", (
            "class AppError(Exception):\n    pass\n"
            "mode = 'r'\n"
            "mode = 'w'\n"
            "open('written.md', mode).write('new')\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["written.md"])

    def test_unreadable_bounded_pages_cannot_pass_the_word_check(self) -> None:
        """Report the missing count and its cause for each unreadable page."""
        self.add_file("README.md", b"\xff")
        (self.repo / "DESIGN.md").symlink_to("absent.md")
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual(check["outcome"], "error")
        self.assertIn("README.md (cannot decode as UTF-8)", stderr)
        self.assertIn("DESIGN.md (no regular target)", stderr)

    def test_python_reads_follow_dictionary_and_format_fields(self) -> None:
        """Follow the selected field even when other arguments also name documents."""
        self.write_config(_PYTHON_POLICY)
        for name in ("selected", "named", "index", "unused", "literal[1]"):
            self.add_file(f"{name}.md", "text\n")
        self.add_file("app.py", (
            "class AppError(Exception):\n    pass\n"
            "paths = {'a': 'selected.md', 'b': 'unused.md'}\n"
            "open(paths.get('a')).read()\n"
            "open('{name}.md'.format(name='named')).read()\n"
            "open('{1}.md'.format('unused', 'index')).read()\n"
            "open('literal[1].md').read()\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["unused.md"])
        self.assertNotIn("not measured", stderr)

    def test_explicit_root_globs_only_reach_matching_paths(self) -> None:
        """Distinguish a glob in a known directory from an unconstrained input."""
        self.write_config(_PYTHON_POLICY)
        for name in ("a.md", "sub/b.md", "sub/a.md", "sub/deep/a.md", "other.org"):
            self.add_file(name, "text\n")
        self.add_file("app.py", (
            "from pathlib import Path\n"
            "class AppError(Exception):\n    pass\n"
            "for item in Path('.').glob('*.md'):\n"
            "    item.read_bytes()\n"
            "for item in Path('.').glob('*/a.md'):\n"
            "    item.read_text()\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual({row["subject"] for row in report_rows(check, "findings")}, {
            "sub/b.md", "sub/deep/a.md", "other.org",
        })
        self.assertIn("a.md (computed read at app.py:5)", stderr)
        self.assertIn("sub/a.md (computed read at app.py:7)", stderr)

    def test_shell_cat_flags_and_elisp_unanchored_reads(self) -> None:
        """Handle shell cat option parsing and unanchored Elisp folder reads."""
        self.write_config(
            _PYTHON_POLICY
            + '\n[checks.elisp-tests]\nadapter = "tests"\n'
            + '[checks.elisp-tests.lisp]\nsuite = "tests/suite.el"\n'
        )
        self.add_file("tests/suite.el", "(require 'ert)\n")
        self.add_file("prompts/flagged.md", "flagged\n")
        self.add_file("prompts/dashed.md", "dashed\n")
        self.add_file("nested/el_dir/item.md", "item\n")
        self.add_file("docs/notel.md", "nope\n")
        self.add_file("reader.sh", (
            "#!/bin/bash\n"
            "cat -n prompts/flagged.md\n"
            "cat -- prompts/dashed.md\n"
            "cat -\n"
        ))
        self.add_file("reader.el", (
            '(defun load-nested (root name)\n'
            '  (insert-file-contents (expand-file-name name (expand-file-name "el_dir" root))))\n'
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        self.assertEqual([row["subject"] for row in report_rows(check, "findings")], ["docs/notel.md"])
        self.assertIn("nested/el_dir/item.md (computed read at reader.el:2)", stderr)
        self.assertNotIn("prompts/flagged.md", stderr)
        self.assertNotIn("prompts/dashed.md", stderr)

    def test_python_read_edge_patterns(self) -> None:
        """Cover escaping joins/parents, absolute overrides, concat prefixes and glob guards."""
        self.write_config(_PYTHON_POLICY)
        self.add_file("prompts/dot.md", "dot\n")
        self.add_file("prompts/as_str.md", "as str\n")
        self.add_file("prompts/unk_parent.md", "unk parent\n")
        self.add_file("nested/sub_concat/item.md", "concat\n")
        self.add_file("dyn_globs/item.md", "glob\n")
        self.add_file("prompts/sub/empty_join.md", "empty join\n")
        self.add_file("docs/abs_right.md", "abs right\n")
        self.add_file("docs/root_abs.md", "root abs\n")
        self.add_file("docs/esc_join.md", "esc join\n")
        self.add_file("docs/esc_parent.md", "esc parent\n")
        self.add_file("docs/no_flags.md", "no flags\n")
        self.add_file("docs/from_call.md", "from call\n")
        self.add_file("docs/glob_arity.md", "glob arity\n")
        self.add_file("app/__init__.py", "")
        self.add_file("app/edges.py", (
            "import os\nfrom pathlib import Path\n"
            "class AppError(Exception):\n    pass\n"
            "def choose() -> str:\n    return 'docs/from_call.md'\n"
            "def load(root: str, name: str) -> None:\n"
            "    (Path('.') / 'prompts' / 'dot.md').read_text()\n"
            "    open(str(Path('prompts/as_str.md'))).read()\n"
            "    open(f'{root}/sub_concat/{name}.md').read()\n"
            "    for item in Path('dyn_globs').glob(name):\n"
            "        item.read_text()\n"
            "    for item in Path('docs/glob_arity.md').parent.glob('a', 'b'):\n"
            "        item.read_text()\n"
            "    (root / Path('prompts') / 'sub' / name).joinpath('').read_text()\n"
            "    (Path('prompts') / '/docs/abs_right.md').read_text()\n"
            "    (Path('/') / 'docs/root_abs.md').read_text()\n"
            "    (Path('prompts') / '..' / '..' / 'docs/esc_join.md').read_text()\n"
            "    Path(__file__).parent.parent.parent.joinpath('docs/esc_parent.md').read_text()\n"
            "    Path(f'{root}/sub').parent.parent.joinpath('prompts/unk_parent.md').read_text()\n"
            "    os.open('docs/no_flags.md')\n"
            "    open(choose()).read()\n"
        ))
        code, stderr, check = self.run_docs()
        self.assertEqual(code, 1, stderr)
        subjects = {str(row["subject"]) for row in report_rows(check, "findings")}
        self.assertEqual(subjects, {
            "docs/abs_right.md", "docs/root_abs.md", "docs/esc_join.md",
            "docs/esc_parent.md", "docs/no_flags.md", "docs/from_call.md",
            "docs/glob_arity.md",
        })
        self.assertIn("nested/sub_concat/item.md (computed read at app/edges.py:10)", stderr)
        self.assertIn("dyn_globs/item.md (computed read at app/edges.py:12)", stderr)
        self.assertIn("prompts/sub/empty_join.md (computed read at app/edges.py:15)", stderr)
        self.assertNotIn("prompts/dot.md", stderr)
        self.assertNotIn("prompts/as_str.md", stderr)
        self.assertIn("prompts/unk_parent.md (computed read at app/edges.py:20)", stderr)


if __name__ == "__main__":
    unittest.main()
