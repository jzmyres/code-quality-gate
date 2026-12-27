"""Tests for inventory classification and configuration errors."""
from __future__ import annotations

import os
import stat
import subprocess
import unittest
from collections.abc import Callable
from pathlib import PurePosixPath
from unittest import mock

from support import BASE_CONFIG, GATE, FixtureCase, output, report_object, report_rows, report_text
from quality_gate import adapters, files, policy
from quality_gate.adapters import load_config
from quality_gate.files import InventoryClasses, Violation

__all__ = ()

LOCKFILE = (GATE / "tests" / "fixtures" / "inventory" / "straight-lockfile.eld").read_text(
    encoding="utf-8",
)
PLAIN_DATA_PATHS = ("requirements.txt", "upstream.patch", "changes.diff", "versions.env", "settings.conf")
SHARED_SUFFIXES = (
    ".asc", ".asy", ".bs", ".bst", ".cls", ".cue", ".ddl", ".dsc", ".dsp", ".for", ".fr", ".frm",
    ".gml", ".gst", ".gts", ".ice", ".inc", ".ks", ".l", ".mc", ".mm", ".mod", ".mojo", ".ms",
    ".msg", ".n", ".nb", ".ncl", ".nl", ".nr", ".odin", ".pbt", ".pc", ".pkl", ".pluginspec",
    ".pm", ".prc", ".pro", ".res", ".rs", ".scd", ".sch", ".scm", ".sip", ".sol", ".spec", ".sql",
    ".ss", ".st", ".star", ".sw", ".tact", ".tl", ".tpl", ".ts", ".tsp", ".tsx", ".typ", ".wlt",
    ".workflow", ".x", ".yy",
)


class InventoryTests(FixtureCase):
    def refused(self) -> None:
        result = self.run_qg("inventory")
        self.assertEqual(result.returncode, 2, output(result))
        self.assertIn("invalid choice: 'inventory'", result.stderr)

    def classified(self) -> tuple[list[str], InventoryClasses, list[Violation]]:
        return files.Inventory(self.repo, load_config(self.repo)).classify()

    def test_inventory_classifies_make_toml_and_yaml(self) -> None:
        expected = {
            "Makefile": "make",
            "nested/GNUmakefile": "make",
            "a.mk": "make",
            "b.toml": "toml",
            "c.yaml": "yaml",
            "d.yml": "yaml",
        }
        for path in expected:
            self.add_file(path, "")
        config = load_config(self.repo)
        _, classes, _ = files.Inventory(self.repo, config).classify()
        self.assertEqual({path: classes.languages[path] for path in expected}, expected)

    def test_emacs_lisp_data_is_config(self) -> None:
        self.add_file("straight/versions/default.eld", LOCKFILE)
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertEqual(classes["straight/versions/default.eld"], "config")
        self.assertNotIn("straight/versions/default.eld", classes.code_paths)
        self.assertEqual(classes.languages["straight/versions/default.eld"], "lisp-data")

    def test_emacs_lisp_data_is_selected_as_data_not_as_code(self) -> None:
        self.add_file("straight/versions/default.eld", LOCKFILE)
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"

[checks.comments]
adapter = "comments"

[checks.source-chars]
adapter = "source_chars"
""")
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        drivers = adapters.language_drivers()
        selected = {
            name: files.select_files(config, config.checks[name], paths, classes, drivers)[0]
            for name in ("lint", "comments", "source-chars")
        }
        self.assertNotIn("straight/versions/default.eld", selected["lint"])
        self.assertNotIn("straight/versions/default.eld", selected["comments"])
        self.assertIn("straight/versions/default.eld", selected["source-chars"])

    def test_directory_locals_data_is_config(self) -> None:
        paths = ("src/.dir-locals.el", "src/.dir-locals-2.el")
        for path in paths:
            self.add_file(path, "((nil . ((fill-column . 80))))\n")
        _, classes, violations = files.Inventory(self.repo, load_config(self.repo)).classify()
        self.assertEqual(violations, [])
        self.assertEqual({classes[path] for path in paths}, {"config"})
        self.assertEqual({classes.languages[path] for path in paths}, {"lisp-data"})
        self.assertTrue(classes.code_paths.isdisjoint(paths))

    def test_plain_data_formats_are_config(self) -> None:
        languages = dict.fromkeys(PLAIN_DATA_PATHS, "plain-data") | {".env": None}
        for path in languages:
            self.add_file(path, "")
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        for path, language in languages.items():
            with self.subTest(path=path):
                self.assertEqual(classes.get(path), "config")
                self.assertEqual(classes.languages[path], language)
                self.assertNotIn(path, classes.code_paths)
        self.assertEqual(violations, [])

    def test_plain_data_formats_are_selected_as_data_not_as_code(self) -> None:
        for path in PLAIN_DATA_PATHS:
            self.add_file(path, 'root = "/home/alice"\n\x1b\n')
        self.write_config(BASE_CONFIG + """
[checks.lint]
adapter = "lint"
[checks.comments]
adapter = "comments"
[checks.source-chars]
adapter = "source_chars"
[checks.path-scope]
adapter = "path_scope"
""")
        result, document = self.run_json("--only", "source-chars", "path-scope")
        self.assertEqual(result.returncode, 1, output(result))
        for name in ("source-chars", "path-scope"):
            findings = report_rows(self.check_by_id(document, name), "findings")
            self.assertCountEqual(
                [report_text(row, "measurement", "path") for row in findings], PLAIN_DATA_PATHS,
            )
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        drivers = adapters.language_drivers()
        for name in ("lint", "comments"):
            selected, _ = files.select_files(config, config.checks[name], paths, classes, drivers)
            self.assertFalse(set(PLAIN_DATA_PATHS).intersection(selected), name)

    def test_plain_data_formats_keep_shebang_and_location_precedence(self) -> None:
        self.add_file("script.txt", "#!/usr/bin/env python3\nprint('code')\n")
        self.add_file("mystery.patch", "#!/usr/bin/env mystery\n")
        self.add_file("README.txt", "Notes\n")
        self.add_file("LICENSE.txt", "Licence\n")
        self.add_file("tests/data.conf", "key = value\n")
        config = load_config(self.repo)
        _, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual([violation.subject for violation in violations], ["mystery.patch"])
        self.assertIsNone(classes.get("mystery.patch"))
        expected = {
            "script.txt": ("python", "python", True),
            "README.txt": ("doc", "plain-data", False),
            "LICENSE.txt": ("doc", "plain-data", False),
            "tests/data.conf": ("fixture", "plain-data", False),
        }
        self.assertEqual(
            {
                path: (classes.get(path), classes.languages.get(path), path in classes.code_paths)
                for path in expected
            },
            expected,
        )

    def test_tex_documents_and_shared_suffixes_are_decided_by_content(self) -> None:
        documents = {
            "paper.tex": "\\documentclass{article}\n",
            "package.sty": "\\ProvidesPackage{demo}\n",
            "class.cls": "\\NeedsTeXFormat{LaTeX2e}\n\\ProvidesClass{demo}\n",
            "refs.bib": "@article{key, title={Title}}\n",
            "style.bbx": "\\DeclareBibliographyStyle{demo}\n",
            "style.bst": "ENTRY { author } {} {}\n",
        }
        for path, content in documents.items():
            self.add_file(path, content)
        self.add_file("Apex.cls", "global class ApexThing {}\n")
        self.add_file("Vba.cls", "VERSION 1.0 CLASS\nBEGIN\nEND\n")
        self.add_file("ambiguous.cls", "not a TeX document\n")
        self.add_file("script.cls", "#!/usr/bin/env python3\nprint('code')\n")
        _paths, classes, violations = self.classified()
        self.assertEqual({classes.get(path) for path in documents}, {"doc"})
        self.assertEqual({classes.languages.get(path) for path in documents}, {"tex"})
        self.assertEqual(classes.get("script.cls"), "python")
        self.assertEqual(
            [(violation.subject, violation.message) for violation in violations],
            [
                (
                    path,
                    f"{path}: unclassified "
                    "(programming language suffix .cls is shared; considered "
                    "Visual Basic 6.0, VBA, TeX, ObjectScript, OpenEdge ABL, JSON, XML; "
                    "content identifies no readable format; move or rename it)",
                )
                for path in ("Apex.cls", "Vba.cls", "ambiguous.cls")
            ],
        )

    def test_public_tex_suffixes_are_documents(self) -> None:
        for suffix in ("aux", "cbx", "dtx", "ins", "lbx", "ltx", "mkii", "mkiv", "mkvi", "toc"):
            with self.subTest(suffix=suffix):
                path = f"article.{suffix}"
                source = files.Source.of_blob(path, b"")
                self.assertEqual(source.file_class(path, discovery=()), "doc")
                self.assertEqual(source.language, "tex")

    def test_only_a_document_preamble_identifies_a_shared_suffix(self) -> None:
        notice = b"\n" * 4097 + b"% licence\n"
        samples = {
            "article.cls": (notice + b"\\ProvidesClass{article}\n", None),
            "author.bst": (b"\xef\xbb\xbfentry % fields\n{ author } {} {}\n", "doc"),
            "Apex.cls": (b"public class Apex {\n/*\n% done\n\\ProvidesClass{demo}\n*/\n}\n", None),
            "Basic.cls": (b"VERSION 1.0 CLASS\nSub Count()\n    READ = 1\nEnd Sub\n", None),
            "unknown.cls": (b"% comment alone\n", None),
            "unknown.bst": (b"FUNCTION missing braces\n", None),
        }
        for path, (content, expected) in samples.items():
            with self.subTest(path=path):
                source = files.Source.of_file(self.add_file(path, content))
                self.assertEqual(source, files.Source.of_blob(path, content))
                self.assertEqual(source.file_class(path, discovery=()), expected)
                if expected is None:
                    self.assertEqual(source.programming_suffix, (self.repo / path).suffix)

    def test_executable_and_unknown_interpreter_override_document_recognition(self) -> None:
        self.add_file("launch.cls", "\\ProvidesClass{launch}\n").chmod(0o755)
        self.add_file("script.bst", "#!/usr/bin/unknown\nENTRY {} {} {}\n")
        _, classes, violations = self.classified()
        self.assertTrue(classes.keys().isdisjoint({"launch.cls", "script.bst"}))
        self.assertEqual([row.subject for row in violations], ["launch.cls", "script.bst"])
        self.assertIn("executable file of no known code language", violations[0].message)
        self.assertIn("unknown interpreter 'unknown'", violations[1].message)

    def test_public_programming_suffixes_select_the_registered_reader(self) -> None:
        groups = {
            "bash": ("bats", "command", "ksh", "pacscript", "sh.in", "tmux", "tool"),
            "lisp": ("emacs", "emacs.desktop"),
            "python": (
                "gyp", "gypi", "lmi", "py3", "pyde", "pyp", "pyt", "spec", "tac", "vpy", "wsgi", "xpy",
            ),
            "make": ("mak", "make", "makefile", "mkfile"),
        }
        expected = {
            f"script.{suffix}": language for language, suffixes in groups.items() for suffix in suffixes
        }
        for path in expected:
            self.add_file(path, "")
        _, classes, violations = self.classified()
        self.assertEqual({path: classes.languages[path] for path in expected}, expected)
        self.assertEqual(violations, [])

    def test_shared_suffixes_pass_for_xml_and_json_of_any_length(self) -> None:
        members = b", ".join(b'"key %d": [-1.5e3, null, "a b"]' % number for number in range(400))
        documents = (
            b'<?xml version="1.0"?>\n<root/>\n',
            b"<root>" + b"<item>text</item>\n" * 400 + b"</root>\n",
            b'{"key": 1}\n',
            b"{" + members + b"}\n",
        )
        for suffix in SHARED_SUFFIXES:
            expected = "doc" if suffix in {".bst", ".cls"} else "other"
            for document in documents:
                path = f"sample{suffix}"
                with self.subTest(path=path, document=document[:20]):
                    source = files.Source.of_blob(path, document)
                    self.assertEqual(source.file_class(path, discovery=()), expected)

    def test_a_long_document_is_recognized_by_its_beginning_alone(self) -> None:
        pattern = b'{"a\\u00e9\\"": [-1.5e+3, true, null, {}], "b": "c d"}'
        document = b"[" + b", ".join([pattern] * 100) + b"]"
        source = files.Source.of_blob("long.rs", document)
        self.assertEqual(source.file_class("long.rs", discovery=()), "other")
        shared = files._SharedSuffixes
        for padding in range(len(pattern) + 1):
            with self.subTest(padding=padding):
                self.assertTrue(shared._json((b" " * padding + document)[:4096]))
        self.assertFalse(shared._json(b"[1, 2]; fn main() {}" + b"\n" * 4076))
        self.assertFalse(shared._json(b"[1, "))
        self.assertTrue(shared._xml(b"<root>".ljust(4096)))
        self.assertFalse(shared._xml(b"<root></root>fn main() {}".ljust(4096)))
        self.assertFalse(shared._xml(b"<root>"))

    def test_shared_suffixes_pass_for_formats_that_are_not_code(self) -> None:
        formats = {
            "release-key.asc": b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n",
            "manual.asc": b"= Manual\n",
            "demo.spec": b"Name: demo\nVersion: 1\n%description\ndemo\n",
            "demo.pc": b"Name: demo\nDescription: demo\nVersion: 1\n",
            "entities.mod": b'<!ENTITY % text "CDATA">\n',
            "room.yy": b'{"name": "room",}\n',
            "manual.l": b".TH demo 1\n",
            "goal.msg": b"std_msgs/Header header\nfloat64 x\n",
            "chart.tpl": b"{{- if .Values.on }}\n",
            "highlights.scm": b"(identifier) @variable\n",
            "board.sch": b"EESchema Schematic File Version 4\n",
        }
        for path, content in formats.items():
            with self.subTest(path=path):
                source = files.Source.of_blob(path, content)
                self.assertEqual(source.file_class(path, discovery=()), "other")
                self.assertTrue(files._SharedSuffixes.names_other_format(PurePosixPath(path).suffix, content))

    def test_undersettled_shared_suffixes_stay_refused_with_considered_kinds(self) -> None:
        for suffix in set(SHARED_SUFFIXES) - {".spec"}:
            path = f"sample{suffix}"
            with self.subTest(path=path):
                source = files.Source.of_blob(path, b" \n")
                self.assertIsNone(source.file_class(path, discovery=()))
                refusal = source._refusal
                assert refusal is not None
                self.assertIn(f"suffix {suffix} is shared", refusal)
        kinds = {
            ".asc": "Public Key, AsciiDoc, AGS Script, JSON, XML;",
            ".rs": "Rust, RenderScript, JSON, XML;",
            ".mod": "XML, NMODL, Modula-2, Linux Kernel Module, AMPL, JSON;",
            ".cue": "JSON, XML;",
        }
        for suffix, expected in kinds.items():
            refusal = files.Source.of_blob(f"sample{suffix}", b" \n")._refusal
            self.assertIn(f"considered {expected}", refusal or "")

    def test_shared_suffixes_keep_code_content_refused(self) -> None:
        samples = {
            "main.rs": b"fn main() {}\n",
            "long.rs": b"[1, 2]; fn main() {}\n" + b"\n" * 5000,
            "generic.ts": b"export class Store<TS> { state: TS }\n",
            "directive.ts": b'"use strict"\n',
            "banner.tsx": b"const banner = `\n<?xml version='1.0'?>`;\n",
            "demo.ice": b'[["cpp:include:list"]]\nmodule Demo {}\n',
            "header.inc": b"<?php include 'menu.inc'; ?>\n<p>text</p>\n",
            "encoded.inc": b"<?xml version='1.0' encoding='unknown'?>\n<root/>\n",
            "Counter.st": b"value\n\t^ 1! !\n\n!Counter methodsFor: 'x'!\n",
            "page.tpl": b"{if $name}{$name}{/if}\n",
            "paper.typ": b"#import \"theme.typ\": *\n",
            "demo.sol": b"contract Demo {}\n",
            "demo.scm": b"(define value 1)\n",
            "demo.msg": b"std_msgs/Header header\n!\n",
            "scan.l": b"<state>\n.TH rule\n",
        }
        for path, content in samples.items():
            with self.subTest(path=path):
                source = files.Source.of_blob(path, content)
                self.assertIsNone(source.file_class(path, discovery=()))
                suffix = PurePosixPath(path).suffix
                self.assertIn(f"suffix {suffix} is shared", source._refusal or "")
                self.assertFalse(files._SharedSuffixes._matches_other_format(suffix, content))

    def test_shared_shell_suffixes_select_shell_and_shebang_still_wins(self) -> None:
        jobs = {
            "job.sbatch": "echo job\n",
            "queue.slurm": "echo queue\n",
        }
        for path, content in jobs.items():
            self.add_file(path, content)
        self.add_file("scripted.sbatch", "#!/bin/sh\necho job\n")
        self.add_file("python.sbatch", "#!/usr/bin/env python3\nprint('job')\n")
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual({classes[path] for path in jobs}, {"bash"})
        self.assertEqual({classes.languages[path] for path in jobs}, {"bash"})
        self.assertEqual(classes["scripted.sbatch"], "bash")
        self.assertEqual(classes["python.sbatch"], "python")

    def test_ordinary_files_of_no_known_kind_are_classified_other(self) -> None:
        ordinary: dict[str, str | bytes] = {
            "versions": "version=1\n",
            "versions.env.bak": "version=1\n",
            "CHANGELOG": "Changes\n",
            "NEWS": "News\n",
            "CHANGELOG.0": "Old changes\n",
            ".github/PULL_REQUEST_TEMPLATE": "Describe the change.\n",
            "docs/htmlxref.cnf": "htmlxref\n",
            "Makefile.am": "SUBDIRS = src\n",
            "configure.ac": "AC_INIT([demo], [1])\n",
            "Cask": "(source gnu)\n",
            "py.typed": "",
            "manual.texi": "@chapter One\n",
            "logo.png": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
            "libdemo.so": b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8,
        }
        for path, content in ordinary.items():
            self.add_file(path, content)
        (self.repo / "libdemo.so").chmod(0o755)
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        inventory = self.check_by_id(document, "inventory")
        self.assertEqual(inventory["outcome"], "pass")
        rows = {
            row["path"]: row
            for row in report_rows(inventory, "measurement", "inventory")
        }
        for path in ordinary:
            with self.subTest(path=path):
                self.assertEqual(rows[path]["class"], "other")
                self.assertIs(rows[path]["code"], expr2=False)
        other = report_object(document, "classes", "other")
        self.assertIs(other["code"], expr2=False)
        self.assertEqual(other["checks"], [])

    def test_valid_inventory_passes(self) -> None:
        self.add_file("b.py", "print('b')\n")
        paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(len(paths), 5)
        self.assertEqual(classes["b.py"], "python")
        self.refused()

    def test_inventory_ignores_ruff_configuration(self) -> None:
        self.write_config(BASE_CONFIG + '\n[checks.lint]\nadapter = "lint"\n')
        self.add_file("ruff.toml", '[lint]\nper-file-ignores = { "a.py" = ["I001"] }\n')
        paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(len(paths), 5)
        self.assertEqual(classes["ruff.toml"], "config")
        self.refused()

    def test_convention_table_classifies_files_by_location_name_and_language(self) -> None:
        expected = {
            "tests/test_case.py": ("python-test", True),
            "pkg/test_widget.py": ("python-test", True),
            "pkg/widget_test.py": ("python-test", True),
            "pkg/testdiscovery.py": ("python-test", True),
            "pkg/conftest.py": ("python-test", True),
            "pkg/cases-test.el": ("lisp-test", True),
            "pkg/cases-tests.el": ("lisp-test", True),
            "pkg/helper.py": ("python", True),
            "scripts/launch": ("bash", True),
            "tests/input.txt": ("fixture", False),
            ".github/workflows/check.yml": ("ci", False),
            "README.md": ("doc", False),
            "LICENSE": ("doc", False),
            "NOTICE.txt": ("doc", False),
            "settings.json": ("config", False),
            "Makefile": ("config", False),
            ".editorconfig": ("config", False),
        }
        for path in expected:
            self.add_file(path, "#!/bin/sh\ntrue\n" if path == "scripts/launch" else "")
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        rows = {
            row["path"]: (row["class"], row["code"])
            for row in report_rows(self.check_by_id(document, "inventory"), "measurement", "inventory")
        }
        self.assertEqual({path: rows[path] for path in expected}, expected)

    def test_file_content_code_is_never_classified_as_other_kind(self) -> None:
        paths = (
            "README.md", "docs/guide.md", "tests/note.txt", ".github/workflows/check.yml",
        )
        for path in paths:
            self.add_file(path, "#!/usr/bin/env python3\nprint('code')\n")
        self.commit_all()
        from quality_gate import survey

        _, classes = survey._survey_inventory(self.repo)
        self.assertEqual(
            {path: classes[path] for path in paths},
            {
                "README.md": "python",
                "docs/guide.md": "python",
                "tests/note.txt": "python-test",
                ".github/workflows/check.yml": "python",
            },
        )

    def test_unknown_shebang_document_is_unclassified(self) -> None:
        self.add_file("docs/notes.md", "#!/usr/bin/env mystery\n")
        self.add_file("broken", "#!\n")
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 2)
        self.assertIn("docs/notes.md: unclassified", text)
        self.assertIn("unknown interpreter 'mystery'", text)
        self.assertIn("broken: unclassified", text)
        self.refused()

    def test_unclassified_file_fails(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env fish\n")
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 1)
        self.assertIn("mystery.txt", text)
        self.assertIn("unclassified", text)
        self.assertIn("unknown interpreter 'fish'", text)
        self.refused()

    def test_executable_file_of_no_known_kind_fails_by_kind(self) -> None:
        path = self.add_file("launch", "echo hello\n")
        path.chmod(0o755)
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 1)
        self.assertIn("launch", text)
        self.assertIn("unclassified", text)
        self.assertIn("executable file of no known code language", text)
        self.refused()

    def test_text_file_with_programming_suffix_and_no_reader_fails_by_name(self) -> None:
        paths = {
            "src/a.dart": ".dart",
            "tool.zig": ".zig",
            "script.ps1": ".ps1",
            "run.awk": ".awk",
            "solve.jl": ".jl",
            "prompt.zsh": ".zsh",
            "build.groovy": ".groovy",
            "module.vb": ".vb",
            "header.h.in": ".h.in",
            "chip.8xp.txt": ".8xp.txt",
            "staged.rs.in": ".rs.in",
            "config.nim.cfg": ".nim.cfg",
            "cache.zig.zon": ".zig.zon",
            "pkg.module.bazel": ".module.bazel",
            "notes.coffee.md": ".coffee.md",
            "script.fish": ".fish",
        }
        for path in paths:
            self.add_file(path, "content\n")
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), len(paths), text)
        for path, suffix in paths.items():
            with self.subTest(path=path):
                self.assertIn(f"{path}: unclassified", text)
                self.assertIn(
                    f"programming language suffix {suffix} has no reader", text,
                )

    def test_shebang_detection_needs_no_patterns(self) -> None:
        self.add_file("script", "#!/bin/sh\necho hi\n")
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(classes["script"], "bash")
        self.refused()

    def test_a_blob_is_classified_like_its_file(self) -> None:
        content = "#!/usr/bin/env --debug python3\nprint(1)\n"
        self.add_file("example.py", content)

        def error_text(call: Callable[[], object]) -> str:
            try:
                call()
            except policy.GateError as error:
                return f"GateError: {error}"
            except TypeError as error:
                return f"TypeError: {error}"
            return "no error"

        disk = error_text(lambda: files.Source.of_file(self.repo / "example.py"))
        blob = error_text(lambda: files.Source.of_blob("example.py", content.encode()))
        self.assertIn("'--debug'", disk)
        self.assertIn("'--debug'", blob)
        self.assertTrue(disk.startswith("GateError: "), disk)
        self.assertTrue(blob.startswith("GateError: "), blob)

    def test_inventory_alone_decides_code(self) -> None:
        result, document = self.run_json("--only", "smoke")
        self.assertEqual(result.returncode, 0, output(result))
        inventory = self.check_by_id(document, "inventory")
        code = {row["path"] for row in report_rows(inventory, "measurement", "inventory") if row["code"]}
        self.assertIn("a.py", code)
        self.assertNotIn("README.md", code)

    def test_shebang_interpreter_skips_env_options_and_assignments(
        self,
    ) -> None:
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env -S python3 -u"),
            "python3",
        )
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env -u VAR python3"),
            "python3",
        )
        self.assertEqual(
            files._shebang_interpreter("#!/usr/bin/env VAR=1 bash"),
            "bash",
        )
        self.assertEqual(files._shebang_interpreter("#!/bin/sh -e"), "sh")
        self.assertIsNone(files._shebang_interpreter("#!/usr/bin/env -i"))
        self.assertIsNone(files._shebang_interpreter("not a shebang"))

    def test_env_interpreter_scan_returns_the_first_command(self) -> None:
        self.assertEqual(
            files._env_interpreter(["-S", "python3", "-u"]), "python3"
        )
        self.assertEqual(
            files._env_interpreter(["-u", "VAR", "python3"]), "python3"
        )
        self.assertEqual(files._env_interpreter(["VAR=1", "bash"]), "bash")
        self.assertIsNone(files._env_interpreter(["-i"]))
        self.assertIsNone(files._env_interpreter([]))

    def test_code_file_by_shebang_in_code_class_passes(self) -> None:
        self.add_file("script", "#!/usr/bin/env python3\nprint('x')\n")
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(classes["script"], "python")
        self.refused()

    def test_a_fifo_is_rejected(self) -> None:
        self.track_fifo()
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 1)
        self.assertIn("pipe", text)
        self.assertIn("unsupported file type FIFO", text)
        self.refused()

    def test_a_socket_is_rejected(self) -> None:
        self.add_file("sock", "regular\n")
        self.git("add", "sock")
        (self.repo / "sock").unlink()
        os.mknod(self.repo / "sock", stat.S_IFSOCK | 0o600)
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 1)
        self.assertIn("sock", text)
        self.assertIn("unsupported file type socket", text)
        self.refused()

    def test_an_untracked_metadata_shaped_name_is_its_own_file(self) -> None:
        name = "160000 " + "1" * 40 + " 0\tREADME.md"
        self.add_file(name, "x\n")
        entries = files.Repository(self.repo).entries()
        paths = [entry.path for entry in entries]
        self.assertIn(name, paths)
        self.assertEqual(paths.count("README.md"), 1)
        for entry in entries:
            if entry.path == name:
                self.assertFalse(entry.gitlink)

    def _inventory_after_deletion(self, *, staged: bool) -> tuple[list[str], list[object]]:
        self.add_file("gone.md", "# gone\n")
        self.git("add", "gone.md")
        (self.repo / "gone.md").unlink()
        if staged:
            self.git("add", "-u", "gone.md")
        paths, _classes, violations = self.classified()
        return paths, list(violations)

    def test_a_deletion_is_not_enumerated(self) -> None:
        for staged in (False, True):
            with self.subTest(staged=staged):
                paths, violations = self._inventory_after_deletion(staged=staged)
                self.assertEqual(violations, [])
                self.assertNotIn("gone.md", paths)
                self.assertEqual(len(paths), 4)
                self.refused()

    def test_a_replaced_worktree_entry_is_not_a_deletion(self) -> None:
        self.add_file("gone.md", "# gone\n")
        self.git("add", "gone.md")
        (self.repo / "gone.md").unlink()
        (self.repo / "gone.md").mkdir()
        paths, _classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertIn("gone.md", paths)
        self.refused()

    def test_shebang_reads_are_bounded(self) -> None:
        path = self.repo / "long-shebang"
        path.write_text(
            "#!/usr/bin/env python3\n" + "x" * 100000 + "\n",
            encoding="utf-8",
        )
        line = files._shebang_line(path)
        self.assertTrue(line.startswith("#!/usr/bin/env python3"))
        self.assertLessEqual(len(line.encode("utf-8")), files._SHEBANG_LIMIT)

    def test_selection_never_selects_a_submodule_for_any_registered_adapter(self) -> None:
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        config = load_config(self.repo)
        paths, classes, violations = files.Inventory(self.repo, config).classify()
        self.assertEqual(violations, [])
        self.assertEqual(classes["code-quality-gate"], "submodule")
        drivers = adapters.language_drivers()
        for name, descriptor in adapters.ADAPTERS.items():
            check = policy.CheckDef(
                id=name,
                adapter=name,
                metric_version="",
                evidence=(),
                spec=None,
                threshold=None,
                descriptor=descriptor,
            )
            selected, selected_classes = files.select_files(
                config, check, paths, classes, drivers,
            )
            with self.subTest(adapter=name):
                self.assertNotIn("code-quality-gate", selected)
                self.assertNotIn("submodule", selected_classes)

    def test_gitlink_is_never_opened_and_is_a_submodule(self) -> None:
        self.git(
            "update-index",
            "--add",
            "--cacheinfo",
            "160000,1111111111111111111111111111111111111111,"
            "code-quality-gate",
        )
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(classes["code-quality-gate"], "submodule")
        self.refused()

    def test_a_gitlink_stage_excludes_the_path_from_shebang_reads(self) -> None:
        self.add_file("script", "#!/bin/sh\necho hi\n")
        self.git("add", "script")
        blob = self.git("hash-object", "-w", "script").stdout.strip()
        self.git("update-index", "--force-remove", "script")
        info = (
            f"100644 {blob} 1\tscript\n"
            f"160000 {'1' * 40} 2\tscript\n"
        )
        subprocess.run(
            ["git", "update-index", "--index-info"],
            cwd=self.repo,
            env=self.env(),
            input=info,
            text=True,
            capture_output=True,
            check=True,
        )
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(classes["script"], "submodule")
        self.refused()

    def test_gate_submodule_passes_the_quick_start_inventory(self) -> None:
        source = self.base / "gate-source"
        source.mkdir()
        env = self.env()
        subprocess.run(
            ["git", "init", "-q", "-b", "main"],
            cwd=source,
            env=env,
            check=True,
        )
        (source / "qg.py").write_text("# gate\n", encoding="utf-8")
        subprocess.run(
            ["git", "add", "qg.py"], cwd=source, env=env, check=True
        )
        subprocess.run(
            ["git", "commit", "-q", "-m", "gate"],
            cwd=source,
            env=env,
            check=True,
        )
        self.git(
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            "-q",
            str(source),
            "code-quality-gate",
        )
        _paths, classes, violations = self.classified()
        self.assertEqual(violations, [])
        self.assertEqual(classes["code-quality-gate"], "submodule")
        hygiene = files.Inventory(self.repo, load_config(self.repo)).hygiene()
        self.assertEqual(hygiene.messages, [])
        self.refused()

    def test_every_violation_is_printed(self) -> None:
        self.add_file("mystery.txt", "#!/usr/bin/env mystery\n")
        executable = self.add_file("other.zzz", "x\n")
        executable.chmod(0o755)
        _paths, _classes, violations = self.classified()
        text = "\n".join(str(row) for row in violations)
        self.assertEqual(len(violations), 2)
        self.assertIn("mystery.txt: unclassified", text)
        self.assertIn("other.zzz: unclassified", text)
        self.assertIn("executable file of no known code language", text)
        self.refused()

    def test_enumeration_failure_fails_inventory(self) -> None:
        env = self.fake_git_failing_ls_files()
        self.assert_enumeration_failure(
            env, "file enumeration failed", "simulated enumeration failure",
        )
        self.refused()

    def test_repo_must_be_top_level_of_work_tree(self) -> None:
        subdirectory = self.repo / "sub"
        subdirectory.mkdir()
        result = self.run_qg("standard", repo=subdirectory)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("expected the top level of a git work tree", text)

    def test_repo_must_be_a_git_work_tree(self) -> None:
        plain = self.base / "plain"
        plain.mkdir()
        result = self.run_qg("standard", repo=plain)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("expected the top level of a git work tree", text)

    def test_a_repo_path_that_cannot_be_resolved_exits_two_and_names_it(self) -> None:
        missing = self.base / "missing"
        result = self.run_qg("standard", repo=missing)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertEqual(result.stdout, "")
        self.assertIn("expected the top level of a git work tree", text)
        self.assertIn(str(missing), text)

    def test_a_repo_path_that_is_not_a_directory_exits_two(self) -> None:
        ordinary = self.add_file("ordinary.txt", "x\n")
        result = self.run_qg("standard", repo=ordinary)
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertEqual(result.stdout, "")
        self.assertIn("got a non-directory", text)

    def test_a_top_level_that_cannot_be_resolved_still_names_it(self) -> None:
        subdirectory = self.repo / "sub"
        subdirectory.mkdir()
        unresolved = self.base / "gone"
        with mock.patch.object(files.Repository, "_toplevel", return_value=str(unresolved)):
            with self.assertRaises(policy.UsageError) as raised:
                files.Repository.resolve(str(subdirectory))
        self.assertEqual(
            str(raised.exception),
            f"{subdirectory.resolve()}: expected the top level of a git work "
            f"tree, got {unresolved}",
        )
        self.refused()

    def test_default_repo_is_the_current_directory(self) -> None:
        result = self.run_qg("standard", include_repo=False, cwd=self.repo)
        self.assertEqual(result.returncode, 0, output(result))
        self.assertIn("Fix order:", result.stdout)
        self.refused()

    def test_missing_config_exits_2(self) -> None:
        self.config_path.unlink()
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)
        self.assertIn("expected", text)
        self.assertIn("missing", text)

    def test_invalid_toml_exits_2(self) -> None:
        self.write_config("[code\n")
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("quality-gate.toml", text)
        self.assertIn("valid TOML", text)

    def test_missing_code_section_is_accepted(self) -> None:
        self.write_config(BASE_CONFIG)
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertIn("Fix order:", text)
        self.refused()

    def test_code_table_is_refused(self) -> None:
        for name, table in (
            ("empty lists", 'patterns = []\nshebangs = []\n'),
            ("patterns not a list", 'patterns = "*.py"\nshebangs = ["python*"]\n'),
            ("pattern not a string", 'patterns = [1]\nshebangs = ["python*"]\n'),
            ("patterns missing", 'shebangs = ["python*"]\n'),
            ("shebangs missing", 'patterns = ["*.py"]\n'),
            ("shebang not a string", 'patterns = ["*.py"]\nshebangs = [1]\n'),
        ):
            with self.subTest(name=name):
                self.write_config(f"{BASE_CONFIG}\n[code]\n{table}")
                result = self.run_qg("standard")
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn("top-level key 'code'", text)
                self.assertIn("inventory alone decides", text)

    def test_hygiene_max_bytes_wrong_type_exits_2(self) -> None:
        self.write_config(BASE_CONFIG + '\n[hygiene]\nmax_bytes = "big"\n')
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("hygiene.max_bytes", text)
        self.assertIn("expected an integer", text)

    def test_hygiene_max_bytes_negative_exits_2(self) -> None:
        self.write_config(BASE_CONFIG + "\n[hygiene]\nmax_bytes = -1\n")
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("hygiene.max_bytes", text)
        self.assertIn(">= 0", text)

    def test_other_invalid_config_values_exit_2(self) -> None:
        cases = [
            (
                "code table is refused",
                'schema = 2\ncode = "x"\n',
                "top-level key 'code'",
            ),
            (
                "hygiene is not a table",
                'hygiene = "x"\n' + BASE_CONFIG,
                "hygiene:",
            ),
        ]
        for name, config, key in cases:
            with self.subTest(name=name):
                self.write_config(config)
                result = self.run_qg("standard")
                text = output(result)
                self.assertEqual(result.returncode, 2, text)
                self.assertIn(key, text)
                self.assertIn("expected", text)

    def test_check_min_tokens_zero_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "clones"\n'
            'min_tokens = 0\n'
        )
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("checks.bad.min_tokens", text)
        self.assertIn(">= 1", text)

    def test_check_without_baseline_is_accepted(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "clones"\n'
            'min_tokens = 50\n'
            'reasons.min_tokens = "exercise the standard minimum clone size"\n'
        )
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 0, text)
        self.assertNotIn("checks.bad.baseline", text)

    def test_check_unknown_key_exits_2(self) -> None:
        self.write_config(
            BASE_CONFIG
            + '\n[checks.bad]\nadapter = "source_chars"\n'
            'extra = 1\n'
        )
        result = self.run_qg("standard")
        text = output(result)
        self.assertEqual(result.returncode, 2, text)
        self.assertIn("checks.bad.extra", text)
        self.assertIn("allowed keys", text)

    def test_no_command_exits_2(self) -> None:
        result = self.run_qg(include_repo=False)
        self.assertEqual(result.returncode, 2, output(result))

    def test_unknown_command_exits_2(self) -> None:
        result = self.run_qg("frobnicate")
        self.assertEqual(result.returncode, 2, output(result))


if __name__ == "__main__":
    unittest.main()


class ExactWorktreeLinkTests(FixtureCase):
    def test_read_link_uses_the_link_spelling_and_refuses_symlink_parents(self) -> None:
        from quality_gate import files

        (self.repo / "link").symlink_to("missing")
        self.assertEqual(files.Repository(self.repo)._link("link"), b"missing")
        folder = self.repo / "dir"
        folder.mkdir()
        (folder / "inner").symlink_to("another")
        (self.repo / "alias").symlink_to("dir")
        with self.assertRaises(OSError):
            files.Repository(self.repo)._link("alias/inner")
