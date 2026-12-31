"""Repository inspection, source languages, file inventory and hygiene.

The programming-language suffixes are the `programming` entries of github-linguist's
`languages.yml`, taken 2026-12-25, in lower case under the MIT licence. The rules for suffixes
that code shares with other formats come from its `heuristics.yml` under the same licence.
"""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import json
import os
import re
import shlex
import shutil
import stat
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import StrEnum
from itertools import islice
from pathlib import Path, PurePath, PurePosixPath
from typing import ClassVar, Final, NamedTuple, TypedDict, override
from xml.parsers import expat

from .json_input import load_json
from .policy import (
    Builtin,
    CheckDef,
    Config,
    ConfigError,
    GateError,
    LanguageRegistry,
    UnsupportedError,
    UsageError,
)
from .runner import RunLimits, RunResult, ExecutionOutcome, Scratch
from .runner import run as run

_SHEBANG_LIMIT = 4096
_GIT_INSPECTION_BUDGET_SECONDS = 600

_SHARED_DIFF_OPTIONS: Final = (
    "--no-ext-diff",
    "--no-textconv",
    "--ignore-submodules=none",
    "--no-relative",
    "--no-color",
    "--submodule=short",
)

_DIFF_OPTIONS: Final = (
    *_SHARED_DIFF_OPTIONS,
    "--inter-hunk-context=0",
    "--src-prefix=a/",
    "--dst-prefix=b/",
)

_DIFF_TREE_OPTIONS: Final = (
    "diff-tree",
    "--stdin",
    "-r",
    "--raw",
    "-z",
    "--no-renames",
    *_SHARED_DIFF_OPTIONS,
)

_UNSUPPORTED_FILE: Final = "unsupported-file"
_UNREADABLE_FILE: Final = "unreadable-file"
_UNCLASSIFIED_FILE: Final = "unclassified-file"
_MISPLACED_CODE: Final = "misplaced-code"
_UNUSED_DIRECTORY: Final = "unused-module-directory"
_IGNORED_FILE: Final = "ignored-file"
_OVERSIZED_FILE: Final = "oversized-file"
_FORBIDDEN_PATH: Final = "forbidden-path"


class Violation(NamedTuple):
    """Report one broken inventory or hygiene rule under its catalog id."""
    rule: str
    subject: str
    message: str

    @override
    def __str__(self) -> str:
        return f"{self.rule}: {self.message}"

    @classmethod
    def unreadable(cls, path: str, message: str) -> Violation:
        """Report a file of the inventory that the gate could not read."""
        return _inventory_violation(_UNREADABLE_FILE, path, message)


def _inventory_violation(rule: str, subject: str, message: str) -> Violation:
    return Violation(f"{Builtin.INVENTORY}/{rule}", subject, message)


def _hygiene_violation(rule: str, path: str, message: str) -> Violation:
    return Violation(f"{Builtin.HYGIENE}/{rule}", path, message)


_INTERPRETER_VERSION = re.compile(r"[0-9]+(?:\.[0-9]+)*$")

_MARKDOWN_SUFFIXES: Final = (".md",)
_TEX_CLASS_SUFFIX: Final = ".cls"
_TEX_STYLE_SUFFIX: Final = ".bst"
_TEX_SUFFIXES: Final = (
    ".tex", ".aux", ".bbx", ".cbx", _TEX_CLASS_SUFFIX, ".dtx", ".ins", ".lbx", ".ltx", ".mkii",
    ".mkiv", ".mkvi", ".sty", ".toc", ".bib", _TEX_STYLE_SUFFIX,
)
_TEX_OPENING = re.compile(
    rb"\\[A-Za-z@]+|(?i:ENTRY|FUNCTION|MACRO|EXECUTE|ITERATE|REVERSE|INTEGERS|STRINGS)\s*\{"
)


def _tex_document(head: bytes) -> bool:
    """Recognize a control word or a braced style command before any other material."""
    lines = (
        line.removeprefix(b"\xef\xbb\xbf").partition(b"%")[0].strip() for line in head.split(b"\n")
    )
    opening = b" ".join(islice(filter(None, lines), 2))
    return _TEX_OPENING.match(opening) is not None


_DOCUMENT_READERS: Final = dict.fromkeys(_TEX_SUFFIXES, _tex_document)


class SourceLanguage(StrEnum):
    """Name a source language, the suffixes that select it and the namespaces its names bind in.

    The first suffix is the language's usual one. A namespace is empty where no reader resolves names.
    """
    suffixes: tuple[str, ...]
    call_namespace: str
    value_namespace: str
    tool_pins: tuple[str, ...]
    is_data: bool

    def __new__(
        cls, name: str, suffixes: tuple[str, ...] = (), call_namespace: str = "", value_namespace: str = "",
        tool_pins: tuple[str, ...] = (),
    ) -> SourceLanguage:
        """Attach the suffixes and namespaces to the member that equals NAME."""
        member = str.__new__(cls, name)
        member._value_ = name
        member.suffixes = suffixes
        member.call_namespace = call_namespace
        member.value_namespace = value_namespace
        member.tool_pins = tool_pins
        member.is_data = not call_namespace and not value_namespace
        return member

    __repr__ = str.__repr__

    PYTHON = "python", (
        ".py", ".pyi", ".pyw", ".gyp", ".gypi", ".lmi", ".py3", ".pyde", ".pyp", ".pyt",
        ".spec", ".tac", ".vpy", ".wsgi", ".xpy",
    ), "module", "module", (
        "coverage_cp312", "coverage_cp313", "execnet", "iniconfig", "mypy", "mypy_extensions",
        "packaging", "pathspec", "pluggy", "pygments", "pytest", "pytest_xdist", "ruff", "typing_extensions",
    )
    BASH = "bash", (
        ".sh", ".bash", ".bats", ".command", ".ksh", ".pacscript", ".sbatch", ".sh.in",
        ".slurm", ".tmux", ".tool",
    ), "function", "variable", ("shfmt",)
    LISP = "lisp", (".el", ".lisp", ".emacs", ".emacs.desktop"), "function", "value"
    LISP_DATA = "lisp-data", (".eld",)
    PLAIN_DATA = "plain-data", (".txt", ".patch", ".diff", ".env", ".conf")
    MARKDOWN = "markdown", _MARKDOWN_SUFFIXES
    TEX = "tex", _TEX_SUFFIXES
    JSON = "json", (".json",)
    MAKE = "make", (".mk", ".mak", ".make", ".makefile", ".mkfile")
    TOML = "toml", (".toml",)
    YAML = "yaml", (".yaml", ".yml")

    @property
    def suffix(self) -> str:
        """Give the suffix that files of the language usually carry."""
        return self.suffixes[0]

    @classmethod
    def of_interpreter(cls, command: str) -> str | None:
        """Name the language a bare COMMAND launches, ignoring any version suffix."""
        return _INTERPRETER_LANGUAGE.get(_INTERPRETER_VERSION.sub("", command))


_DISCOVERY_SUFFIX = SourceLanguage.PYTHON.suffix
_LANGUAGE_BY_SUFFIX = {suffix: language.value for language in SourceLanguage for suffix in language.suffixes}
_LANGUAGE_BY_NAME = dict.fromkeys(("makefile", "gnumakefile"), SourceLanguage.MAKE.value) | dict.fromkeys(
    (".dir-locals.el", ".dir-locals-2.el"), SourceLanguage.LISP_DATA.value,
)
_INTERPRETER_LANGUAGE = dict.fromkeys(
    ("sh", "bash", "rbash", "dash", "ksh", "mksh", "posh"), SourceLanguage.BASH.value,
) | {"python": SourceLanguage.PYTHON.value, "emacs": SourceLanguage.LISP.value}


class _ProgrammingSuffixes:
    """Hold the programming-language file suffixes and their lookup."""
    SUFFIXES: Final = frozenset({
    ".4dm", ".4gl", ".4th", ".6pl", ".6pm", ".8xp", ".8xp.txt", "._coffee", "._js", "._ls", ".a51", ".abap",
    ".ada", ".adb", ".ado", ".adp", ".ads", ".agc", ".agda", ".ah1", ".ah2", ".ahk", ".ahkl", ".aidl", ".aj",
    ".ak", ".al", ".aleo", ".alg", ".als", ".ampl", ".angelscript", ".apex", ".apl", ".app", ".app.src",
    ".applescript", ".arc", ".arr", ".as", ".asax", ".asc", ".ascx", ".asd", ".asddls", ".ash", ".ashx",
    ".asl", ".asm", ".asmx", ".asp", ".aspx", ".asy", ".au3", ".aug", ".auk", ".avs", ".avsi", ".aw", ".awk",
    ".axd", ".axi", ".axi.erb", ".axs", ".axs.erb", ".b", ".bal", ".baml", ".bas", ".bash", ".bat", ".bats",
    ".bb", ".bbappend", ".bbclass", ".bdy", ".be", ".befunge", ".bend", ".bf", ".bi", ".bicep",
    ".bicepparam", ".bison", ".bmx", ".bones", ".boo", ".boot", ".bpl", ".bqn", ".bro", ".brs", ".bs",
    ".bsl", ".bst", ".bsv", ".builder", ".bzl", ".c", ".c++", ".c3", ".cairo", ".cake", ".capnp", ".carbon",
    ".cats", ".cbl", ".cc", ".ccp", ".cdc", ".cdf", ".cds", ".cedar", ".ceylon", ".cfc", ".cfm", ".cfml",
    ".cgi", ".cginc", ".ch", ".chpl", ".chs", ".circom", ".cirru", ".cj", ".cjs", ".cjsx", ".ck", ".cl",
    ".cl2", ".clar", ".click", ".clj", ".cljc", ".cljs", ".cljs.hl", ".cljscm", ".cljx", ".clle", ".clp",
    ".cls", ".clue", ".clw", ".cmake", ".cmake.in", ".cmd", ".cnc", ".cob", ".cobol", ".cocci", ".coffee",
    ".coffee.erb", ".coffee.md", ".com", ".command", ".compact", ".containerfile", ".coq", ".cp", ".cpp",
    ".cppm", ".cps", ".cpy", ".cql", ".cr", ".cs", ".cs.pp", ".csc", ".csd", ".csh", ".csx", ".ctl", ".ctp",
    ".cts", ".cu", ".cue", ".cuh", ".curry", ".cw", ".cwl", ".cxx", ".cy", ".cyp", ".cypher", ".d", ".dart",
    ".das", ".dats", ".dax", ".db2", ".dcl", ".ddl", ".decls", ".dfm", ".dfy", ".dhall", ".di", ".djs",
    ".dlm", ".dm", ".dml", ".do", ".dockerfile", ".doh", ".dpr", ".druby", ".dsc", ".dsl", ".dsp", ".dsr",
    ".duby", ".dwl", ".dyalog", ".dyl", ".dylan", ".e", ".ebuild", ".ec", ".ecl", ".eclass", ".eclxml",
    ".edgeql", ".eh", ".el", ".eld", ".eliom", ".eliomi", ".elm", ".elv", ".em", ".emacs", ".emacs.desktop",
    ".emberscript", ".eq", ".erl", ".es", ".es6", ".escript", ".esdl", ".ets", ".ex", ".exs", ".eye", ".f",
    ".f03", ".f08", ".f77", ".f90", ".f95", ".factor", ".fan", ".fancypack", ".fcgi", ".feature", ".fir",
    ".fish", ".flex", ".flix", ".flux", ".fnc", ".fnl", ".for", ".forth", ".fp", ".fpp", ".fppi", ".fr",
    ".frag", ".frg", ".frm", ".frt", ".fs", ".fsh", ".fshader", ".fsi", ".fst", ".fsti", ".fsx", ".fth",
    ".ftl", ".ftlh", ".fun", ".fut", ".fx", ".fxh", ".fy", ".g", ".g4", ".gaml", ".gap", ".gawk", ".gco",
    ".gcode", ".gd", ".gdb", ".gdbinit", ".gdshader", ".gdshaderinc", ".gemspec", ".geo", ".geom", ".gf",
    ".gi", ".gjs", ".gleam", ".glf", ".glsl", ".glslf", ".glslv", ".gml", ".gms", ".gno", ".gnu", ".gnuplot",
    ".go", ".god", ".golo", ".goose", ".gp", ".grace", ".groovy", ".grt", ".gs", ".gsc", ".gsh", ".gshader",
    ".gsp", ".gst", ".gsx", ".gtpl", ".gts", ".gvy", ".gyp", ".gypi", ".h", ".h++", ".h.in", ".ha", ".hack",
    ".hats", ".hb", ".hc", ".hcl", ".hexpat", ".hh", ".hhi", ".hic", ".hip", ".hlean", ".hlsl", ".hlsli",
    ".hoon", ".hpp", ".hqf", ".hql", ".hrl", ".hs", ".hs-boot", ".hsc", ".hurl", ".hx", ".hxsl", ".hxx",
    ".hy", ".i", ".i3", ".i7x", ".ice", ".iced", ".icl", ".idc", ".idr", ".ig", ".ihlp", ".ijm", ".ijs",
    ".ik", ".il", ".ily", ".imba", ".inc", ".ink", ".inl", ".ino", ".intr", ".io", ".iol", ".ipf", ".ipp",
    ".isl", ".ispc", ".iss", ".ixx", ".j", ".jac", ".jai", ".jake", ".janet", ".jav", ".java", ".javascript",
    ".jbuilder", ".jcl", ".jflex", ".jison", ".jisonlex", ".jl", ".jq", ".js", ".js.erb", ".jsb", ".jscad",
    ".jsfl", ".jsh", ".jslib", ".jsm", ".jsonnet", ".jsp", ".jspre", ".jss", ".jsx", ".jte", ".just", ".k",
    ".kak", ".kerml", ".kid", ".kk", ".kojo", ".krl", ".ks", ".ksh", ".ksy", ".kt", ".ktm", ".kts", ".l",
    ".lagda", ".langium", ".las", ".lasso", ".lasso8", ".lasso9", ".ld", ".lds", ".lean", ".leo", ".lex",
    ".lfe", ".lgt", ".lhs", ".libsonnet", ".lid", ".lidr", ".ligo", ".linq", ".liq", ".lisp", ".litcoffee",
    ".livecodescript", ".lkml", ".ll", ".lmi", ".lobster", ".logtalk", ".lol", ".lookml", ".lp", ".lpr",
    ".ls", ".lsf", ".lsl", ".lslp", ".lsp", ".lua", ".luau", ".lvclass", ".lvlib", ".lvproj", ".ly", ".m",
    ".m2", ".m3", ".m4", ".ma", ".mak", ".make", ".makefile", ".mako", ".mao", ".maple", ".mata", ".matah",
    ".mathematica", ".matlab", ".mawk", ".maxhelp", ".maxpat", ".maxproj", ".mbt", ".mc", ".mcfunction",
    ".mch", ".mcr", ".md", ".metal", ".metta", ".mf", ".mg", ".mill", ".minid", ".mint", ".mirah", ".mjs",
    ".mk", ".mkfile", ".ml", ".ml4", ".mli", ".mligo", ".mlir", ".mll", ".mly", ".mm", ".mmk", ".mms", ".mo",
    ".mod", ".module.bazel", ".mojo", ".monkey", ".monkey2", ".moo", ".moon", ".move", ".mp", ".mpl", ".mps",
    ".mq4", ".mq5", ".mqh", ".mrc", ".ms", ".msd", ".msg", ".mspec", ".mss", ".mt", ".mts", ".mu", ".mud",
    ".muf", ".mumps", ".mxt", ".myt", ".mzn", ".n", ".nas", ".nasl", ".nasm", ".nawk", ".nb", ".nbp", ".nc",
    ".ncl", ".ne", ".nearley", ".ned", ".nf", ".ni", ".nim", ".nim.cfg", ".nimble", ".nimrod", ".nims",
    ".nit", ".nix", ".njs", ".nl", ".nlogo", ".nomad", ".nqp", ".nr", ".nse", ".nsh", ".nsi", ".nss", ".nu",
    ".numpy", ".numpyw", ".numsc", ".nut", ".ny", ".ob2", ".odin", ".ol", ".omgrofl", ".ooc", ".opa",
    ".opal", ".opencl", ".opy", ".orc", ".os", ".overpassql", ".ox", ".oxh", ".oxo", ".oxygene", ".oz", ".p",
    ".p4", ".p6", ".p6l", ".p6m", ".p8", ".pac", ".pacscript", ".pact", ".pan", ".parrot", ".pas", ".pascal",
    ".pasm", ".pat", ".pb", ".pbi", ".pbt", ".pc", ".pck", ".pd_lua", ".pddl", ".pde", ".peggy", ".pegjs",
    ".pep", ".perl", ".pgsql", ".ph", ".php", ".php3", ".php4", ".php5", ".phps", ".phpt", ".pig", ".pike",
    ".pir", ".pkb", ".pkg", ".pkl", ".pks", ".pl", ".pl1", ".pl6", ".plb", ".pli", ".plot", ".pls", ".plsql",
    ".plt", ".pluginspec", ".plx", ".pm", ".pm6", ".pml", ".pmod", ".podsl", ".podspec", ".pogo", ".polar",
    ".pony", ".por", ".pov", ".pp", ".pprx", ".pq", ".praat", ".prawn", ".prc", ".prg", ".pri", ".pro",
    ".prolog", ".prw", ".ps1", ".psc", ".psd1", ".psgi", ".psm1", ".purs", ".pwn", ".pxd", ".pxi", ".py",
    ".py3", ".pyde", ".pyi", ".pyp", ".pyt", ".pyw", ".pyx", ".q", ".qasm", ".qbs", ".qc", ".ql", ".qll",
    ".qml", ".qnt", ".qs", ".r", ".r2", ".r3", ".rabl", ".rake", ".raku", ".rakumod", ".rascript", ".rb",
    ".rbbas", ".rbfrm", ".rbi", ".rbmnu", ".rbres", ".rbtbar", ".rbuild", ".rbuistate", ".rbw", ".rbx",
    ".rbxs", ".rchit", ".rd", ".re", ".reb", ".rebol", ".red", ".reds", ".rego", ".rei", ".religo", ".res",
    ".resi", ".resource", ".rex", ".rexx", ".rg", ".rhai", ".rhistory", ".ring", ".rkt", ".rktd", ".rktl",
    ".rl", ".rmiss", ".robot", ".roc", ".rockspec", ".rpgle", ".rpy", ".rs", ".rs.in", ".rsc", ".rsh",
    ".rsx", ".ru", ".ruby", ".s", ".sage", ".sagews", ".sail", ".sas", ".sats", ".sbatch", ".sbt", ".sc",
    ".scad", ".scala", ".scd", ".sce", ".scenic", ".sch", ".sci", ".scm", ".sco", ".scpt", ".scrbl", ".sdc",
    ".sed", ".self", ".sexp", ".sh", ".sh-session", ".sh.in", ".shader", ".shen", ".sieve", ".sig", ".sip",
    ".sj", ".sjs", ".sk", ".sl", ".slang", ".sld", ".sls", ".slurm", ".sma", ".smali", ".smithy", ".smk",
    ".sml", ".smt", ".smt2", ".snakefile", ".sol", ".sp", ".spc", ".spec", ".spin", ".sps", ".sqf", ".sql",
    ".sqlrpgle", ".sra", ".sru", ".srw", ".ss", ".ssjs", ".st", ".stan", ".star", ".sthlp", ".story",
    ".surql", ".sv", ".svh", ".sw", ".swg", ".swift", ".swig", ".sysml", ".t", ".tac", ".tact", ".tag",
    ".talon", ".tape", ".tcc", ".tcl", ".tcl.in", ".tcsh", ".td", ".tesc", ".tese", ".tf", ".tfvars",
    ".thor", ".thrift", ".thy", ".tl", ".tla", ".tlv", ".tm", ".tmux", ".tofu", ".toit", ".tolk", ".tool",
    ".tpb", ".tpl", ".tpp", ".tps", ".trg", ".trigger", ".ts", ".tsp", ".tsrx", ".tst", ".tsx", ".tu",
    ".txl", ".txx", ".typ", ".ua", ".uc", ".udo", ".uno", ".upc", ".uplc", ".ur", ".urs", ".v", ".vala",
    ".vapi", ".vark", ".vb", ".vba", ".vbhtml", ".vbs", ".vcl", ".veo", ".verse", ".vert", ".veryl", ".vh",
    ".vhd", ".vhdl", ".vhf", ".vhi", ".vho", ".vhs", ".vht", ".vhw", ".vim", ".vim9", ".vimrc", ".vmb",
    ".volt", ".vpy", ".vrx", ".vs", ".vsh", ".vshader", ".vw", ".vy", ".w", ".wast", ".wat", ".watchr",
    ".wdl", ".webidl", ".wesl", ".wgsl", ".whiley", ".wisp", ".wl", ".wlk", ".wls", ".wlt", ".wlua",
    ".workflow", ".wren", ".ws", ".wsgi", ".x", ".x10", ".x68", ".xc", ".xdc", ".xi", ".xm", ".xojo_code",
    ".xojo_menu", ".xojo_report", ".xojo_script", ".xojo_toolbar", ".xojo_window", ".xpl", ".xproc", ".xpy",
    ".xq", ".xql", ".xqm", ".xquery", ".xqy", ".xrl", ".xs", ".xsh", ".xsjs", ".xsjslib", ".xsl", ".xslt",
    ".xtend", ".xzap", ".y", ".yacc", ".yap", ".yar", ".yara", ".yrl", ".yul", ".yy", ".z3", ".zap", ".zeek",
    ".zep", ".zig", ".zig.zon", ".zil", ".zimpl", ".zmpl", ".zpl", ".zs", ".zsh", ".zsh-theme",
})

    @classmethod
    def suffix(cls, path: PurePath) -> str:
        """Keep a compound programming suffix intact for both selection and refusal."""
        name = path.name.lower()
        position = name.find(".")
        while position >= 0:
            suffix = name[position:]
            if suffix in cls.SUFFIXES:
                return suffix
            position = name.find(".", position + 1)
        return path.suffix.lower()


class _FormatRule(NamedTuple):
    """Name a format that uses a shared suffix and the patterns that identify it.

    Every pattern of PRESENT must match and ABSENT must not. A rule without patterns settles nothing.
    """
    kind: str
    present: tuple[str, ...] = ()
    absent: str | None = None
    code: bool = False

    def identifies(self, text: str) -> bool:
        """Report whether TEXT has every required pattern and not the excluded one."""
        found = [re.search(pattern, text, re.ASCII | re.MULTILINE) for pattern in self.present]
        return bool(found) and all(found) and not (
            self.absent and re.search(self.absent, text, re.ASCII | re.MULTILINE)
        )


class _SharedSuffixes:
    """Decide from the head of a file whether a suffix that code shares names another format there."""
    RULES: Final[Mapping[str, tuple[_FormatRule, ...]]] = {
        ".asc": (
            _FormatRule("Public Key", (r"^(----[- ]BEGIN|ssh-(rsa|dss)) ",)),
            _FormatRule("AsciiDoc", (r"^[=-]+\s|\{\{[A-Za-z]",)),
            _FormatRule("AGS Script"),
        ),
        ".asy": (_FormatRule("LTspice Symbol", (r"^SymbolType[ \t]",)), _FormatRule("Asymptote")),
        ".bs": (
            _FormatRule(
                "Bikeshed", (r"""^(?i:<pre\s+class)\s*=\s*('|\"|\b)metadata\b('|\"|\b)[^>\r\n]*>""",),
            ),
            _FormatRule("BrighterScript"), _FormatRule("Bluespec BH"),
        ),
        _TEX_STYLE_SUFFIX: (_FormatRule("BibTeX Style"), _FormatRule("BuildStream")),
        _TEX_CLASS_SUFFIX: (
            _FormatRule("Visual Basic 6.0"), _FormatRule("VBA"), _FormatRule("TeX"),
            _FormatRule("ObjectScript"), _FormatRule("OpenEdge ABL"),
        ),
        ".cue": (),
        ".ddl": (),
        ".dsc": (),
        ".dsp": (
            _FormatRule(
                "Microsoft Developer Studio Project", ("# Microsoft Developer Studio Generated Build File",),
            ),
            _FormatRule("Faust"),
        ),
        ".for": (_FormatRule("Forth"), _FormatRule("Fortran")),
        ".fr": (_FormatRule("Forth"), _FormatRule("Frege"), _FormatRule("Text")),
        ".frm": (
            _FormatRule("VBA"), _FormatRule("Visual Basic 6.0"), _FormatRule("INI", (r"\ATYPE=VIEW",)),
        ),
        ".gml": (
            _FormatRule("Graph Modeling Language", (r"(?i:^\s*(graph|node)\s+\[$)",)),
            _FormatRule("Gerber Image", (r"^[DGMT][0-9]{2}\*$",)),
            _FormatRule("Game Maker Language"),
        ),
        ".gst": (),
        ".gts": (_FormatRule("Gerber Image", (r"^G0.",)), _FormatRule("Glimmer TS")),
        ".ice": (_FormatRule("Slice"),),
        ".inc": (
            _FormatRule("Motorola 68K Assembly"), _FormatRule("PHP"), _FormatRule("SourcePawn"),
            _FormatRule("NASL"), _FormatRule("POV-Ray SDL"), _FormatRule("Pascal"),
            _FormatRule("BitBake"), _FormatRule("Assembly"),
        ),
        ".ks": (),
        ".l": (
            _FormatRule("Common Lisp", (r"\(def(un|macro)\s",), code=True),
            _FormatRule("Lex", (r"^(%[%{}]xs|<.*>)",), code=True),
            _FormatRule("Roff", (r"^\.[A-Za-z]{2}(\s|$)",)),
            _FormatRule("PicoLisp"),
        ),
        ".mc": (
            _FormatRule("Win32 Message File", (r"(?i)^[ \t]*(\/\*\s*)?MessageId=|^\.$",)),
            _FormatRule("M4"), _FormatRule("Monkey C"),
        ),
        ".mm": (),
        ".mod": (
            _FormatRule("XML", ("<!ENTITY ",)), _FormatRule("NMODL"), _FormatRule("Modula-2"),
            _FormatRule("Linux Kernel Module"), _FormatRule("AMPL"),
        ),
        ".mojo": (_FormatRule("Mojo"),),
        ".ms": (
            _FormatRule("Roff", (r"^[.'][A-Za-z]{2}(\s|$)",)),
            _FormatRule("Unix Assembly"), _FormatRule("MiniScript"), _FormatRule("MAXScript"),
        ),
        ".msg": (
            _FormatRule(
                "OMNeT++ MSG",
                (
                    r"^cplusplus\(?[\S]*\)?[\s]*\{?\{?|^namespace[\s]+([^.\s]*\.)*[^.\s]*;|^struct[\s]+[\S]+"
                    r"|^message[\s]+[\S]+(extends )?[\S]*[\s]*|^packet[\s]+[\S]+"
                    r"|^class[\s]+[\S]+(extends )?[\S]*[\s]*|^enum[\s]+[\S]+|^import ([^.\s]*\.)*[^.\s]*;",
                ),
                code=True,
            ),
            _FormatRule(
                "ROS Interface",
                (r"(?i)^[a-z]\w*(?:\/[a-z]\w*)?(?:<=\d+)?(?:\[(?:<=\d+)?\])?\s+\w+\b",),
                absent=r"^\s*[^\s@#\w-]",
            ),
        ),
        ".n": (_FormatRule("Roff", (r"^[.']",)), _FormatRule("Nemerle")),
        ".nb": (),
        ".ncl": (
            _FormatRule("Gerber Image", (r"^[DGMT][0-9]{2}\*(?:\r?\n|\r)",)),
            _FormatRule(
                "Nickel",
                (
                    r"^let(?:\srec)?(?:\s[a-zA-Z_][a-zA-Z0-9_]*)?"
                    r"""|^import\s"[^"]+"\s+as\s|std\.[a-zA-Z_][a-zA-Z0-9_]*\.""",
                ),
                code=True,
            ),
            _FormatRule("Text", ("THE_TITLE",)),
            _FormatRule("NCL"),
        ),
        ".nl": (_FormatRule("NL", (r"^(b|g)[0-9]+ ",)), _FormatRule("NewLisp")),
        ".nr": (_FormatRule("Roff", (r"^\.",)), _FormatRule("Noir")),
        ".odin": (
            _FormatRule("Object Data Instance Notation", (r"(?:^|<)\s*[A-Za-z0-9_]+\s*=\s*<",)),
            _FormatRule("Odin"),
        ),
        ".pbt": (),
        ".pc": (
            _FormatRule("Pro*C", (r"^\s*EXEC\s+SQL\s",), code=True),
            _FormatRule(
                "pkg-config", (r"^Name:[ \t]+\S", r"^Description:[ \t]+\S", r"^Version:[ \t]+\S"),
            ),
        ),
        ".pkl": (_FormatRule("Pkl"), _FormatRule("Pickle")),
        ".pluginspec": (),
        ".pm": (
            _FormatRule(
                "Perl",
                (
                    r"\buse\s+(?:strict\b|v?5\b)|^\s*use\s+(?:constant|overload)\b"
                    r"|^\s*(?:\*|(?:our\s*)?@)EXPORT\s*="
                    r"|^\s*package\s+[^\W\d]\w*(?:::\w+)*\s*(?:[;{]|\sv?\d)"
                    r"|[\s$][^\W\d]\w*(?::\w+)*->[a-zA-Z_\[({]",
                ),
                absent=r"^\s*use\s+v6\b",
                code=True,
            ),
            _FormatRule("Raku", (r"^\s*(?:use\s+v6\b|\bmodule\b|\b(?:my\s+)?class\b)",), code=True),
            _FormatRule("X PixMap", (r"^\s*\/\* XPM \*\/",)),
        ),
        ".prc": (),
        ".pro": (
            _FormatRule(
                "Proguard", (r"^-(include\b.*\.pro$|keep\b|keepclassmembers\b|keepattributes\b)",),
            ),
            _FormatRule("Prolog", (r"^[^\[#]+:-",), code=True),
            _FormatRule("INI", ("last_client=",)),
            _FormatRule("QMake"), _FormatRule("IDL"),
        ),
        ".res": (_FormatRule("ReScript"),),
        ".rs": (_FormatRule("Rust"), _FormatRule("RenderScript")),
        ".scd": (
            _FormatRule(
                "SuperCollider", (r"(?i:\^(this|super)\.|^\s*(~\w+\s*=\.|SynthDef\b))",), code=True,
            ),
            _FormatRule("Markdown", (r"^#+\s+(NAME|SYNOPSIS|DESCRIPTION)",)),
        ),
        ".sch": (
            _FormatRule(
                "KiCad Schematic",
                (
                    r"\AEESchema Schematic File Version[ \t]+[0-9]+[ \t]*(?:\r?\n|\r|\Z)"
                    r"|\Av[ \t]+[0-9]{8}[ \t]+[0-9]+[ \t]*(?:\r?\n|\r|\Z)",
                ),
            ),
        ),
        ".scm": (
            _FormatRule(
                "Tree-sitter Query",
                (
                    r"\(#[\w-]+[!\?]|(?:[\)\]]\s*[\*\+\?](?:\s|$))|(?:^\s*\w+:\s*[\(\[\"])"
                    r"|\(#(?:set!|(?:not-)?(?:any-of|match)\?)|@[\w.-]+(?:\)\s|$)",
                ),
                absent=r"\([+\-:<>\/=~\)]",
            ),
            _FormatRule("Scheme"),
        ),
        ".sip": (
            _FormatRule("Quartus Simulation IP", (r"^[ \t]*set_global_assignment\b",)), _FormatRule("SIP"),
        ),
        ".sol": (
            _FormatRule(
                "Solidity",
                (
                    r"\bpragma\s+solidity\b|\b(?:abstract\s+)?contract\s+[a-zA-Z$_][a-zA-Z0-9$_]*"
                    r"(?:\s+is\s+(?:[a-zA-Z0-9$_][^\{]*?)?)?\s*\{",
                ),
                code=True,
            ),
            _FormatRule("Gerber Image", (r"^[DGMT][0-9]{2}\*(?:\r?\n|\r)",)),
        ),
        ".spec": (
            _FormatRule(
                "RPM Spec",
                (
                    r"^[ \t]*(?i:Name):[ \t]*[^ \t\r\n]",
                    r"^[ \t]*(?i:Version|Release):[ \t]*[^ \t\r\n]",
                    r"^[ \t]*%(?:description|prep|build|install|files|changelog)(?:[ \t]|\r?$)",
                ),
            ),
        ),
        ".sql": (
            _FormatRule("PLpgSQL"), _FormatRule("SQLPL"), _FormatRule("PLSQL"), _FormatRule("TSQL"),
            _FormatRule("SQL"),
        ),
        ".ss": (),
        ".st": (_FormatRule("StringTemplate"), _FormatRule("Smalltalk")),
        ".star": (_FormatRule("STAR", (r"^loop_\s*$",)), _FormatRule("Starlark")),
        ".sw": (_FormatRule("Sway"),),
        ".tact": (_FormatRule("Tact"),),
        ".tl": (_FormatRule("Teal"), _FormatRule("Type Language")),
        ".tpl": (
            _FormatRule("Go Template", (r"""\{\{-?\s*(\`?\"\\?\"?|\/\*\s|\w*)\b""",)),
            _FormatRule("Smarty"),
        ),
        ".ts": (_FormatRule("TypeScript"),),
        ".tsp": (
            _FormatRule(
                "TypeSpec",
                (r"^(import|using|namespace|interface|op|model|scalar|alias|union|enum)\s",),
                code=True,
            ),
            _FormatRule(
                "TSPLIB data", (r"^(NAME|TYPE|DIMENSION|EDGE_WEIGHT_TYPE|EDGE_WEIGHT_FORMAT)\s*:",),
            ),
        ),
        ".tsx": (_FormatRule("TSX"),),
        ".typ": (_FormatRule("Typst"),),
        ".wlt": (
            _FormatRule("Unity3D Asset", (r"^%TAG !u! tag:unity3d\.com,",)),
            _FormatRule("Wolfram Language"),
        ),
        ".workflow": (),
        ".x": (
            _FormatRule("DirectX 3D File", (r"^xof 030(2|3)(?:txt|bin|tzip|bzip)\b",)),
            _FormatRule("RPC"), _FormatRule("Logos"), _FormatRule("Linker Script"),
        ),
        ".yy": (_FormatRule("JSON", (r"\A\s*[{\[]",)), _FormatRule("Yacc")),
    }
    _CUT_JSON_TOKEN: Final = re.compile(r'\s*(?:\\?[\w+.-]*|"(?:[^"\\]|\\.)*\\?)', re.DOTALL)

    @classmethod
    def refusal(cls, suffix: str) -> str:
        """Say why a programming SUFFIX is refused, naming the kinds considered for a shared one."""
        rules = cls.RULES.get(suffix)
        if rules is None:
            return f"programming language suffix {suffix} has no reader"
        kinds = ", ".join(dict.fromkeys((*(rule.kind for rule in rules), "JSON", "XML")))
        return (
            f"programming language suffix {suffix} is shared; considered {kinds}; "
            "content identifies no readable format"
        )

    @classmethod
    def names_other_format(cls, suffix: str, head: bytes) -> bool:
        """Report whether SUFFIX is shared and HEAD shows JSON, XML or another format that is not code."""
        return suffix in cls.RULES and (
            cls._json(head) or cls._xml(head) or cls._matches_other_format(suffix, head)
        )

    @classmethod
    def _matches_other_format(cls, suffix: str, head: bytes) -> bool:
        """Report whether the first rule of SUFFIX that identifies HEAD is for a format that is not code."""
        text = head.decode("utf-8-sig", "replace")
        return not next((rule.code for rule in cls.RULES[suffix] if rule.identifies(text)), True)

    @classmethod
    def _json(cls, head: bytes) -> bool:
        """Recognize a JSON object or array, or its beginning when HEAD fills the reading limit."""
        text = head.decode("utf-8-sig", "replace")
        if not text.lstrip().startswith(("{", "[")):
            return False
        try:
            load_json(text)
        except json.JSONDecodeError as error:
            return len(head) == _SHEBANG_LIMIT and cls._CUT_JSON_TOKEN.fullmatch(text, error.pos) is not None
        except (ValueError, RecursionError):
            return False
        return True

    @staticmethod
    def _xml(head: bytes) -> bool:
        """Recognize XML without PHP, or its beginning when HEAD fills the reading limit."""
        elements: list[str] = []
        instructions: list[str] = []
        parser = expat.ParserCreate()
        parser.StartElementHandler = lambda name, _attributes: elements.append(name)
        parser.ProcessingInstructionHandler = lambda target, _content: instructions.append(target.lower())
        try:
            parser.Parse(head, len(head) < _SHEBANG_LIMIT)
        except (expat.ExpatError, LookupError, ValueError):
            return False
        return bool(elements) and "php" not in instructions


def _is_data_language(language: str | None) -> bool:
    return any(member.value == language and member.is_data for member in SourceLanguage)


_SHEBANG_ENV = "env"
_TYPE_NAMES = {
    stat.S_IFIFO: "FIFO",
    stat.S_IFSOCK: "socket",
    stat.S_IFCHR: "character device",
    stat.S_IFBLK: "block device",
}


@dataclass(frozen=True)
class _GitFile:
    """Hold the repository-relative name and index mode returned by Git enumeration."""
    path: str
    mode: str | None

    @property
    def gitlink(self) -> bool:
        """Identify an index entry whose mode denotes a submodule commit."""
        return self.mode == "160000"


@dataclass(frozen=True)
class _HygieneResult:
    violations: list[Violation]
    summary: str
    error: GateError | None = None

    @property
    def messages(self) -> list[str]:
        """Give the printed line of each violation, or of the error that stopped the check."""
        lines = [str(row) for row in self.violations] if self.error is None else [str(self.error)]
        return [f"{Builtin.HYGIENE}: {line}" for line in lines]

class GitInspectionError(GateError):
    """Preserve the failed Git command and any subprocess result for higher-level diagnostics."""
    def __init__(self, message: str, argv: list[str], *, result: RunResult | None = None) -> None:
        super().__init__(message)
        self.argv = argv
        self.result = result


@dataclass(frozen=True)
class Repository:
    """Read the files under a root and inspect them with Git under one invocation policy.

    The Git inspections need the root to be the top of a work tree; reading a file does not.
    """
    root: Path
    env: dict[str, str] | None = field(default=None, kw_only=True)
    limits: RunLimits = field(
        default=RunLimits(budget_seconds=_GIT_INSPECTION_BUDGET_SECONDS, capture_limit=None), kw_only=True,
    )
    execute: Callable[..., RunResult] | None = field(default=None, kw_only=True)

    NUMSTAT: ClassVar[tuple[str, ...]] = ("--numstat", "--no-renames", "-z")
    PATCH: ClassVar[tuple[str, ...]] = ("--patch", "--unified=0")

    @classmethod
    def resolve(cls, value: str | None) -> Repository:
        """Resolve the requested directory and require it to be the root of a Git worktree."""
        raw = Path(value) if value is not None else Path.cwd()
        try:
            root = raw.resolve(strict=True)
        except OSError as error:
            raise UsageError(
                f"{raw}: expected the top level of a git work tree, got {error}"
            ) from error
        if not root.is_dir():
            raise UsageError(
                f"{root}: expected the top level of a git work tree, got a non-directory"
            )
        repository = cls(root)
        top = Path(repository._toplevel())
        try:
            top = top.resolve(strict=True)
        except OSError as error:
            raise UsageError(
                f"{root}: expected the top level of a git work tree, got {top}"
            ) from error
        if top != root:
            raise UsageError(
                f"{root}: expected the top level of a git work tree, got {top}"
            )
        return repository

    def _toplevel(self) -> str:
        try:
            return self.run(
                ["--attr-source=HEAD", "rev-parse", "--show-toplevel"], "git rev-parse",
            ).stdout_text.strip()
        except GitInspectionError as error:
            result = error.result
            assert result is not None
            outcome = ExecutionOutcome.from_execution(result.execution)
            if not outcome.completed:
                detail = _git_failure_detail(result, (0,))
                if outcome.error:
                    raise UsageError(f"{self.root}: cannot run git: {detail}") from error
            else:
                detail = result.stderr_text.strip() or "git rev-parse failed"
            raise UsageError(
                f"{self.root}: expected the top level of a git work tree, got {detail}"
            ) from error

    def run(self, args: list[str], what: str, *, expected: tuple[int, ...] = (0,)) -> RunResult:
        """Run one Git inspection of the repository and reject unexpected exit statuses.

        Global options may precede the command; they do not exempt a diff from the fixed options.
        """
        position = _git_command_index(args)
        command = args[position]
        if command not in {"diff", "log", "status"}:
            return self._run_git(args, what, expected=expected)
        if command != "status":
            args = [*args[:position + 1], *_DIFF_OPTIONS, *args[position + 1:]]
        with Scratch.directory(prefix="qg-git-") as directory:
            prefix = self._inspection_options(Path(directory))
            return self._run_git([*prefix, *args], what, expected=expected)

    def _inspection_options(self, directory: Path) -> list[str]:
        """Use live Git data without info/attributes or info/exclude, even in linked worktrees."""
        layout = self._run_git(
            ["rev-parse", "--path-format=absolute", "--git-common-dir", "--show-object-format"],
            "Git common directory and object format",
        )
        path, algorithm = layout.stdout.removesuffix(b"\n").rsplit(b"\n", 1)
        common = Path(os.fsdecode(path))
        private = self.root.absolute() / ".git"
        if not private.is_dir():
            location = self._run_git(["rev-parse", "--absolute-git-dir"], "Git worktree directory")
            private = Path(os.fsdecode(location.stdout.removesuffix(b"\n")))
        (directory / "HEAD").write_bytes((private / "HEAD").read_bytes())
        for entry in (private / "index", *private.glob("sharedindex.*")):
            if entry.is_file():
                shutil.copy2(entry, directory / entry.name)
        (directory / "config.worktree").symlink_to(private / "config.worktree")
        for name in ("objects", "refs", "packed-refs", "shallow", "config", "reftable", "logs"):
            (directory / name).symlink_to(common / name)
        empty_tree = hashlib.new(algorithm.decode("ascii"), b"tree 0\0").hexdigest()
        return ["--git-dir", str(directory), "--attr-source", empty_tree]

    def _launch_git(
        self, argv: list[str], verb: str, *, stdin: bytes | None = None,
    ) -> RunResult:
        launch = run if self.execute is None else self.execute
        with Scratch.shared_answer(verb):
            result = (
                launch(argv, env=self.env, limits=self.limits)
                if stdin is None
                else launch(argv, env=self.env, stdin=stdin, limits=self.limits)
            )
            if (
                verb in {"show", "cat-file"}
                and stdin is None
                and result.returncode == 0
                and not result.output_truncated
            ):
                Scratch.read_object(argv[0], result.stdout)
            return result

    def _run_git(
        self,
        args: list[str],
        what: str,
        *,
        expected: tuple[int, ...] = (0,),
        stdin: bytes | None = None,
    ) -> RunResult:
        worktree = (
            ["--work-tree", str(self.root.absolute())]
            if args[0] not in {"init", "clone"} and os.path.lexists(self.root / ".git")
            else []
        )
        argv = [
            "git",
            "--no-optional-locks",
            "--no-replace-objects",
            "-c",
            f"safe.directory={self.root}",
            "-c",
            "core.fsmonitor=false",
            "-c",
            "diff.autoRefreshIndex=true",
            "-c",
            "core.excludesFile=/dev/null",
            "-c",
            "core.attributesFile=/dev/null",
            "-c",
            "diff.renames=false",
            "-c",
            "core.quotePath=false",
            "-C",
            str(self.root),
            *worktree,
            *args,
        ]
        result = self._launch_git(argv, args[_git_command_index(args)], stdin=stdin)
        outcome = ExecutionOutcome.from_execution(result.execution)
        if outcome.completed:
            if result.returncode in expected:
                return result
            if ability := _unsupported_git_ability(result.stderr_text, args):
                version = self._launch_git(["git", "--version"], "").stdout_text.strip()
                raise UsageError(f"{version} does not support {ability}")
        detail = _git_failure_detail(result, expected)
        raise GitInspectionError(f"{what} failed: {detail}", argv, result=result)

    def records(self, args: list[str], what: str) -> list[str]:
        """List the NUL-delimited records Git prints, with surrogate escapes for non-UTF-8 names."""
        raw = self.run(args, what).stdout
        return [record for record in raw.decode("utf-8", "surrogateescape").split("\0") if record]

    @dataclass(frozen=True)
    class Commit:
        sha: str
        parents: tuple[str, ...]
        subject: str
        trailers: frozenset[str] = frozenset()

        @property
        def parent(self) -> str | None:
            """Return the first parent commit, or None for a root or shallow boundary commit."""
            return self.parents[0] if self.parents else None

    @dataclass(frozen=True)
    class DiffEntry:
        path: str
        old_mode: str
        new_mode: str
        old_sha: str = ""
        new_sha: str = ""

    def commit(self, value: str) -> tuple[str | None, str]:
        """Give the commit VALUE names, and why it does not when it names none."""
        checked = self.run(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{value}^{{commit}}"],
            f"git rev-parse for {value!r}", expected=(0, 1),
        )
        if checked.returncode == 1:
            return None, "got no such revision"
        return checked.stdout_text.strip(), ""

    def commits(
        self, base: str, head: str, operation: str, *, trailer: str | None = None,
    ) -> list[Repository.Commit]:
        """Read BASE..HEAD in topological order with parents, subject and optional trailer values."""
        expected, tail = (
            (4, f"%n%(trailers:key={trailer},valueonly,unfold=true)")
            if trailer is not None else (3, "")
        )
        log = self.run(
            ["log", "-z", "--topo-order", f"--format=%H%n%P%n%s{tail}", f"{base}..{head}", "--"],
            operation,
        )
        if log.output_truncated:
            raise MeasurementUnavailableError(f"incomplete history for {operation}")
        text = log.stdout_text.removesuffix("\0")
        if not text:
            return []
        return [_commit_record(row, operation, expected) for row in text.split("\0")]

    def raw_diff(self, base: str | None, commit: str, operation: str) -> list[Repository.DiffEntry]:
        """List the paths one diff changes, with their old and new modes."""
        source = base or self.run(
            ["hash-object", "-t", "tree", os.devnull], f"{operation}: empty tree",
        ).stdout_text.strip()
        records = self.records(["diff", "--raw", "--no-abbrev", "-z", source, commit, "--"], operation)
        if len(records) % 2:
            raise GateError(f"{operation}: expected a path after each raw diff header")
        entries: list[Repository.DiffEntry] = []
        for header, path in zip(records[0::2], records[1::2], strict=True):
            old_mode, new_mode, old_sha, new_sha, _ = header.removeprefix(":").split()
            entries.append(Repository.DiffEntry(path, old_mode, new_mode, old_sha, new_sha))
        return entries

    def raw_diffs_batch(
        self, pairs: Sequence[tuple[str, str]], operation: str,
    ) -> dict[tuple[str, str], list[Repository.DiffEntry]]:
        """List the raw diff entries for multiple (base, commit) pairs in batched diff-tree calls."""
        unique = list(dict.fromkeys(pairs))
        results: dict[tuple[str, str], list[Repository.DiffEntry]] = {pair: [] for pair in unique}
        if not unique:
            return results
        rounds: list[list[tuple[str, str]]] = []
        for pair in unique:
            for group in rounds:
                if all(existing_commit != pair[1] for _, existing_commit in group):
                    group.append(pair)
                    break
            else:
                rounds.append([pair])
        for group in rounds:
            by_commit = {commit: (base, commit) for base, commit in group}
            payload = "".join(f"{commit} {base}\n" for base, commit in group).encode("ascii")
            output = self._run_git([*_DIFF_TREE_OPTIONS], operation, stdin=payload)
            if output.output_truncated:
                raise MeasurementUnavailableError(f"incomplete {operation}")
            records = output.stdout.decode("utf-8", "surrogateescape").split("\0")
            if records and not records[-1]:
                records.pop()
            index = 0
            current: list[Repository.DiffEntry] | None = None
            while index < len(records):
                record = records[index]
                if not record.startswith(":"):
                    found = by_commit.get(record)
                    if found is None:
                        raise GateError(f"{operation}: unexpected diff-tree commit {record!r}")
                    current = results[found]
                    index += 1
                    continue
                if current is None or index + 1 >= len(records):
                    raise GateError(f"{operation}: expected a path after each raw diff header")
                old_mode, new_mode, old_sha, new_sha, _ = record.removeprefix(":").split()
                current.append(
                    Repository.DiffEntry(records[index + 1], old_mode, new_mode, old_sha, new_sha)
                )
                index += 2
        return results

    def cat_file_batch(
        self, specs: Sequence[str], what: str,
    ) -> dict[str, tuple[str, bytes] | None]:
        """Read multiple Git objects in one batch, returning (kind, content) or None if missing."""
        unique = list(dict.fromkeys(specs))
        if not unique:
            return {}
        payload = b"".join(spec.encode("utf-8", "surrogateescape") + b"\0" for spec in unique)
        result = self._run_git(["cat-file", "--batch", "-Z"], what, stdin=payload)
        if result.output_truncated:
            raise MeasurementUnavailableError(f"incomplete {what}")
        raw = result.stdout
        objects: dict[str, tuple[str, bytes] | None] = {}
        position = 0
        with Scratch.shared_answer("cat-file"):
            for spec in unique:
                end = raw.find(b"\0", position)
                if end < 0:
                    raise MeasurementUnavailableError(f"incomplete {what} for {spec}")
                header = raw[position:end]
                if _cat_file_missing(header, spec):
                    objects[spec] = None
                    position = end + 1
                    continue
                parts = header.rsplit(b" ", 2)
                if len(parts) != 3 or not parts[2].isdigit():
                    raise GateError(f"{what}: malformed cat-file header {header!r}")
                size = int(parts[2])
                start = end + 1
                finish = start + size
                if finish >= len(raw) or raw[finish:finish + 1] != b"\0":
                    raise MeasurementUnavailableError(f"incomplete {what} body for {spec}")
                content = raw[start:finish]
                Scratch.read_object("git", content)
                objects[spec] = (parts[1].decode("ascii", "replace"), content)
                position = finish + 1
        return objects

    def cat_file_sizes(
        self, specs: Sequence[str], what: str,
    ) -> dict[str, tuple[str, int] | None]:
        """Read object types and byte sizes in one batch without inflating object contents."""
        unique = list(dict.fromkeys(specs))
        if not unique:
            return {}
        payload = b"".join(spec.encode("utf-8", "surrogateescape") + b"\0" for spec in unique)
        result = self._run_git(
            ["cat-file", "--batch-check=%(objecttype) %(objectsize)", "-Z"], what, stdin=payload,
        )
        if result.output_truncated:
            raise MeasurementUnavailableError(f"incomplete {what}")
        records = result.stdout.split(b"\0")
        if len(records) != len(unique) + 1 or records[-1]:
            raise MeasurementUnavailableError(f"incomplete {what}")
        sizes: dict[str, tuple[str, int] | None] = {}
        for spec, header in zip(unique, records[:-1], strict=True):
            if _cat_file_missing(header, spec):
                sizes[spec] = None
                continue
            parts = header.rsplit(b" ", 1)
            if len(parts) != 2 or not parts[1].isdigit():
                raise GateError(f"{what}: malformed cat-file size header {header!r}")
            sizes[spec] = (parts[0].decode("ascii", "replace"), int(parts[1]))
        return sizes

    def entries(self) -> list[_GitFile]:
        """Enumerate repository entries, including gitlinks with no worktree entry.

        A gitlink names a commit rather than a file.
        """
        deleted = set(self.records(["ls-files", "--deleted", "-z"], "deleted-file enumeration"))
        entries = [entry for entry in self._staged() if entry.gitlink or entry.path not in deleted]
        entries.extend(_GitFile(name, None) for name in self.untracked_files("file enumeration"))
        return sorted(entries, key=lambda entry: entry.path)

    def _staged(self) -> Iterator[_GitFile]:
        for record in self.records(["ls-files", "-s", "-z"], "file enumeration"):
            metadata, _separator, name = record.partition("\t")
            fields = metadata.split()
            yield _GitFile(name, fields[0] if fields else None)

    def untracked_files(self, what: str = "untracked-file selection") -> list[str]:
        """List repository paths outside the index while honoring no ignore file but .gitignore."""
        return self.records(["ls-files", "--others", "--exclude-per-directory=.gitignore", "-z"], what)

    def worktree_clean(self, commit: str, operation: str) -> bool:
        """Report whether tracked changes, untracked paths and hidden index edits are all absent."""
        status = self.run(
            ["status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none"], operation,
        )
        return not status.stdout and not any(
            live.changed for live in self.compare_hidden_paths(commit, operation).values()
        )

    def changed_paths(self, commit: str, operation: str) -> set[str]:
        """Combine committed, staged and working-tree changes while honoring hidden index flags."""
        names = set()
        for comparison in ([commit, "HEAD"], ["--cached"], []):
            names.update(self._diff_names(comparison, operation))
        hidden = self.compare_hidden_paths(commit, operation)
        names.update(path for path, live in hidden.items() if live.changed)
        return names

    def live_diff_paths(self, commit: str, operation: str) -> list[str]:
        """Return every live change against the judged commit, keeping deletions."""
        names = dict.fromkeys(self._diff_names([commit], operation))
        for path, live in self.compare_hidden_paths(commit, operation).items():
            if live.changed:
                names[path] = None
            else:
                names.pop(path, None)
        return list(names)

    def _diff_names(self, comparison: list[str], operation: str) -> list[str]:
        return self.records(["diff", "--name-only", "-z", *comparison, "--"], operation)

    def compare_hidden_paths(self, commit: str, operation: str) -> dict[str, _LiveComparison]:
        """Read paths masked by Git index flags and compare their live blobs with the specified commit."""
        hidden = self._hidden_paths(operation)
        if not hidden:
            return {}
        base = {}
        for row in self.records(["ls-tree", "-rz", commit], operation):
            metadata, path = row.split("\t", 1)
            if path in hidden:
                mode, _, digest = metadata.split()
                base[path] = mode, digest
        return {path: self._live_comparison(path, base.get(path), operation) for path in sorted(hidden)}

    def _hidden_paths(self, operation: str) -> set[str]:
        rows = self.records(["ls-files", "-v", "-z"], operation)
        return {row[2:] for row in rows if row[0].islower() or row[0] == "S"}

    def _live_comparison(self, path: str, base: tuple[str, str] | None, operation: str) -> _LiveComparison:
        mode, digest = base or (None, None)
        try:
            stamp = self.stamp(path)
            if stamp is None:
                return _LiveComparison(mode, None, None, mode is not None)
            live_mode, content = self.blob(path, stamp[2])
            final = self.stamp(path)
        except (OSError, GateError) as error:
            raise GateError(f"{operation}: cannot verify live input {path!r}: {error}") from error
        if final != stamp:
            raise GateError(f"{operation}: live input {path!r} changed during inspection")
        live_digest = _worktree_digest(content, digest)
        return _LiveComparison(mode, live_mode, content, base != (live_mode, live_digest))

    def open_parent(self, relative: str) -> int:
        """Open a path's parent relative to the root without following directory symlinks."""
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for part in PurePosixPath(relative).parts[:-1]:
                following = os.open(
                    part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor
                )
                os.close(descriptor)
                descriptor = following
            return descriptor
        except OSError:
            os.close(descriptor)
            raise

    def stamp(self, relative: str) -> tuple[int, ...] | None:
        """Capture file identity and stat metadata for later evidence freshness comparisons."""
        try:
            parent = self.open_parent(relative)
            try:
                info = os.stat(PurePosixPath(relative).name, dir_fd=parent, follow_symlinks=False)
            finally:
                os.close(parent)
        except (FileNotFoundError, NotADirectoryError):
            return None
        return (info.st_dev, info.st_ino, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    def blob(self, relative: str, mode: int) -> tuple[str | None, bytes | None]:
        """Compute the Git blob identity of a live regular file or link using its index mode."""
        if stat.S_ISLNK(mode):
            return "120000", self._link(relative)
        if not stat.S_ISREG(mode):
            return None, None
        return "100755" if mode & stat.S_IXUSR else "100644", self.read(relative)

    def _link(self, relative: str) -> bytes:
        parent = self.open_parent(relative)
        try:
            return os.readlink(os.fsencode(PurePosixPath(relative).name), dir_fd=parent)
        finally:
            os.close(parent)

    def read(self, relative: str) -> bytes | None:
        """Read bytes from a regular repository entry while rejecting unsafe substitutions.

        A failure after the file opened is an _InputError that the run refuses; see ReadRecord.
        """
        parent = -1
        try:
            parent = self.open_parent(relative)
            name = PurePosixPath(relative).name
            if not stat.S_ISREG(os.stat(name, dir_fd=parent, follow_symlinks=False).st_mode):
                return None
            return _read_regular_at(
                parent, name, path=self.root / relative,
                nonregular=f"cannot scan {relative}: expected a regular file",
            )
        except OSError as error:
            raise GateError(f"cannot scan {relative}: {error}") from error
        finally:
            if parent >= 0:
                os.close(parent)

    def read_input(self, relative: str) -> bytes | None:
        """Read a file that judges the tree through the regular-file guard, or None when it is absent."""
        path = self.root / relative
        expected = f"{path}: input: expected a regular file"
        try:
            content = self.read(relative)
        except _InputError:
            raise
        except GateError as error:
            if isinstance(error.__cause__, FileNotFoundError):
                return None
            raise _InputError(f"{expected}, got {error.__cause__ or error}") from error
        if content is None:
            raise _InputError(f"{expected}, got {_input_kind(path)}")
        return content

    def read_text(self, relative: str) -> str:
        """Decode a source file as UTF-8 and name it in any read failure."""
        try:
            return (self.root / relative).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            raise GateError(f"cannot read {relative}: {error}") from error


_GIT_OPTION_REFUSAL = re.compile(
    r"unknown option: (-\S+)"
    r"|error: unknown (option|switch) [`']([^']+)'"
    r"|(?:error: invalid option|fatal: unrecognized argument): (-\S+)"
)
_GIT_OPTION_PREFIX = {"option": "--", "switch": "-"}


def _cat_file_missing(header: bytes, spec: str) -> bool:
    encoded = spec.encode("utf-8", "surrogateescape")
    return header == encoded + b" missing" or header == encoded + b" ambiguous"


def _commit_record(row: str, operation: str, expected: int) -> Repository.Commit:
    parts = row.split("\n", expected - 1)
    if len(parts) != expected:
        raise GateError(f"{operation}: malformed commit record {row!r}")
    trailers = frozenset(line.strip() for line in "".join(parts[3:]).splitlines()) - {""}
    return Repository.Commit(parts[0], tuple(parts[1].split()), parts[2], trailers)


def _git_command_index(args: list[str]) -> int:
    position = 0
    while args[position].startswith("-"):
        position += 2 if args[position] in {"-c", "-C", "--git-dir", "--attr-source"} else 1
    return position


def _unsupported_git_ability(stderr: str, args: list[str]) -> str | None:
    refusal = _GIT_OPTION_REFUSAL.match(stderr)
    if refusal is None:
        return None
    if refusal[1]:
        return f"git {refusal[1].partition('=')[0]}"
    option = refusal[4] or f"{_GIT_OPTION_PREFIX[refusal[2]]}{refusal[3]}"
    return f"git {args[_git_command_index(args)]} {option.partition('=')[0]}"


def _git_failure_detail(result: RunResult, expected: tuple[int, ...]) -> str:
    outcome = ExecutionOutcome.from_execution(result.execution)
    diagnostic = result.stderr_text.strip()
    if not outcome.completed:
        detail = result.error or f"git {result.execution}"
        return f"{detail}: {diagnostic}" if diagnostic else detail
    if diagnostic:
        statuses = " or ".join(map(str, expected))
        return f"expected exit status {statuses}, got {result.returncode}: {diagnostic}"
    return f"git exited {result.returncode}"


@dataclass(frozen=True)
class DiffBase:
    """The commit a diff check judged from, and the value that named it."""

    commit: str
    source: str

    def measurement(self) -> dict[str, str]:
        """Expose the selected commit and reference used to judge changed-source checks."""
        return {"commit": self.commit, "source": self.source}


@dataclass(frozen=True)
class DiffBaseOverride:
    """The commit the diff checks of one run judge from, resolved once.

    --diff-base names the change the caller judges: a runner's item base, a
    landing check's main commit, or CI's pushed base. An unusable value is an
    error. Every check receives the same resolved commit even if a branch moves.
    """

    base: DiffBase | None = None
    error: ConfigError | None = None
    policy_bases: dict[str, tuple[str | None, str]] = field(default_factory=dict)

    @classmethod
    def requested(cls, root: Path, value: str | None) -> DiffBaseOverride:
        """Resolve --diff-base once, keeping a failure for each diff check."""
        if value is None:
            return cls()
        if not value.strip():
            return cls(
                error=ConfigError(
                    f"--diff-base {value!r}: expected a commit id, "
                    "got an empty value"
                )
            )
        commit, problem = Repository(root).commit(value)
        if commit is None:
            return cls(
                error=ConfigError(
                    f"--diff-base {value!r}: expected an existing commit, "
                    f"{problem}"
                )
            )
        return cls(base=DiffBase(commit, "--diff-base"))

    def pin(self, root: Path, references: Iterable[str]) -> None:
        """Resolve requested comparison references before a check can move them."""
        if self.base is None and self.error is None:
            for ref in references:
                self.policy_revision(root, ref)

    def policy_revision(self, root: Path, reference: str) -> tuple[str | None, str]:
        """Resolve a comparison reference once before using it to judge changes."""
        if reference not in self.policy_bases:
            self.policy_bases[reference] = Repository(root).commit(reference)
        return self.policy_bases[reference]

    def for_scope(self, root: Path, policy_base: str) -> DiffBase:
        """Use the caller's resolved commit or the check's pinned comparison reference."""
        if self.error is not None:
            raise self.error
        if self.base is not None:
            return self.base
        return self._policy_base(root, policy_base)

    def _policy_base(self, root: Path, policy_base: str) -> DiffBase:
        commit, problem = self.policy_revision(root, policy_base)
        if commit is None:
            raise GateError(
                f"base {policy_base!r}: expected an existing revision, {problem}"
            )
        return DiffBase(commit, "base")


@dataclass(frozen=True)
class _LiveComparison:
    base_mode: str | None
    live_mode: str | None
    content: bytes | None
    changed: bool


def _worktree_digest(content: bytes | None, expected: str | None) -> str | None:
    if content is None or expected is None:
        return None
    algorithm = "sha1" if len(expected) == 40 else "sha256"
    return _blob_name(content, algorithm)


def _blob_name(content: bytes, algorithm: str) -> str:
    digest = hashlib.new(algorithm, f"blob {len(content)}\0".encode())
    digest.update(content)
    return digest.hexdigest()


@dataclass
class CheckScope:
    """Track the requested check scope and any evidence that causes it to widen.

    MAP_NAMES lists every scope with the name the repository map shows for it.
    """
    FULL: ClassVar[str] = "full"
    PARTIAL: ClassVar[str] = "partial"
    TARGETED: ClassVar[str] = "targeted"
    PREFLIGHT: ClassVar[str] = "preflight"
    MAP_NAMES: ClassVar[Mapping[str, str]] = {
        FULL: FULL, PARTIAL: TARGETED, TARGETED: TARGETED, PREFLIGHT: TARGETED,
    }

    Report = TypedDict("Report", {
        "scope": str,
        "base": str | None,
        "resolved_base": str | None,
        "diff_base": dict[str, str] | None,
        "policy_diff_bases": dict[str, str],
        "changed_paths": list[str] | None,
        "widening_reasons": list[str],
    }, total=False)

    name: str
    reference: str | None = None
    commit: str | None = None
    changed: frozenset[str] | None = None
    reason: str | None = None
    reasons: list[str] = field(default_factory=list)
    judged: DiffBaseOverride = field(default_factory=DiffBaseOverride)

    @classmethod
    def requested(
        cls, *, full: bool = False, only: list[str] | None = None, preflight: bool = False,
    ) -> CheckScope:
        """Derive the initial evaluation scope from CLI selectors."""
        if preflight:
            return cls(cls.PREFLIGHT)
        if full:
            return cls(cls.FULL)
        if only is not None:
            return cls(cls.PARTIAL)
        return cls(cls.TARGETED, "main")

    def resolve(self, root: Path, judged: str | None) -> None:
        """Resolve the judged commit and changed files, widening when Git evidence is incomplete."""
        self.judged = DiffBaseOverride.requested(root, judged)
        repository = Repository(root)
        if self.name == self.PREFLIGHT:
            self._resolve_preflight(repository, judged)
            return
        if self.name == self.FULL:
            base = self.judged.base
            if self.judged.error is not None:
                raise UsageError(str(self.judged.error))
            if base is not None:
                operation = f"check: --full --diff-base {judged!r}: changed-file selection"
                self.changed = _scope_paths(repository, base.commit, operation)
            return
        self._resolve_reference(repository, judged)

    def _resolve_reference(self, repository: Repository, judged: str | None) -> None:
        base = self.judged.base
        if base is not None:
            self.reference = None
            target = base.commit
            operation = f"check: --diff-base {judged!r}: changed-file selection"
        else:
            reference = self.reference
            if reference is None:
                return
            resolved, problem = repository.commit(reference)
            if resolved is None:
                self.reason = f"scope base unavailable: {reference!r} {problem}"
                return
            operation = f"check: {reference!r}: changed-file selection"
            merged = _merge_base(repository, resolved, operation)
            if merged is None:
                self.reason = f"scope merge base unavailable for {reference!r}"
                return
            target = merged
        self.commit = target
        self.changed = _scope_paths(repository, target, operation)

    def _resolve_preflight(self, repository: Repository, judged: str | None) -> None:
        base = self.judged.base
        if base is None:
            raise UsageError(str(self.judged.error))
        self.commit = base.commit
        operation = f"check: --preflight --diff-base {judged!r}: changed-file selection"
        self.changed = _scope_paths(repository, base.commit, operation)

    def report(self) -> Report:
        """Emit the requested base and effective changed-file scope for the run document."""
        judged = self.judged
        return {
            "scope": self.name,
            "base": self.reference,
            "resolved_base": self.commit,
            "diff_base": judged.base.measurement() if judged.base else None,
            "policy_diff_bases": {
                ref: commit for ref, (commit, _) in judged.policy_bases.items() if commit is not None
            },
            "changed_paths": sorted(self.changed) if self.changed is not None else None,
            "widening_reasons": ([self.reason] if self.reason else []) + self.reasons,
        }


def _merge_base(repository: Repository, commit: str, operation: str) -> str | None:
    result = repository.run(["merge-base", commit, "HEAD"], f"{operation}: merge-base", expected=(0, 1))
    if result.returncode == 1:
        return None
    if base := result.stdout_text.strip():
        return base
    raise GitInspectionError(f"{operation}: merge-base returned no revision", list(result.argv))


def _scope_paths(repository: Repository, commit: str, operation: str) -> frozenset[str]:
    try:
        names = repository.changed_paths(commit, operation)
        return frozenset(names).union(repository.untracked_files(operation))
    except GateError as error:
        raise UsageError(str(error)) from error


def _selects_class(check: CheckDef, name: str) -> bool:
    """Tell whether a check's adapter judges the files of a class."""
    item = InventoryClasses.TABLE.get(name)
    return (
        item is not None and item.selectable
        and check.judges(test=item.test, code=item.code)
    )


def selection_classes(check: CheckDef, classes: Mapping[str, str]) -> list[str]:
    """Return the classes of the files that a check's adapter judges."""
    return sorted(name for name in set(classes.values()) if _selects_class(check, name))


def _driver_supported(check: CheckDef, language: str | None, drivers: LanguageRegistry | None) -> bool:
    """Report whether a known language provides the driver a check's profile rule requires."""
    descriptor = check.descriptor
    if drivers is None or descriptor is None:
        return True
    rule = descriptor.profile_rule
    if rule.repository_wide or rule.driver is None:
        return True
    return language is not None and rule.supports(language, drivers)


def _file_selected(
    config: Config, check: CheckDef, path: str, classes: dict[str, str],
    drivers: LanguageRegistry | None,
) -> bool:
    """Report whether one file passes a check's narrowing, kind, language binding and driver rule."""
    if not isinstance(classes, InventoryClasses) or path not in classes.languages:
        language_selected = True
    else:
        language = classes.languages[path]
        bound = config.evidence_languages(check)
        language_selected = (not bound or language in bound) and _driver_supported(check, language, drivers)
    return _selects_class(check, classes.get(path, "")) and language_selected


def select_files(
    config: Config,
    check: CheckDef,
    files: list[str],
    classes: dict[str, str],
    drivers: LanguageRegistry | None = None,
) -> tuple[list[str], list[str]]:
    """Return the inventoried paths and selected class names for a check definition."""
    descriptor = check.descriptor
    if descriptor is not None and descriptor.selects_inventory_code:
        assert isinstance(classes, InventoryClasses)
        selected = sorted(classes.code_paths.intersection(files))
        return selected, sorted({classes[path] for path in selected})
    names = selection_classes(check, classes)
    selected = sorted(
        path for path in files if _file_selected(config, check, path, classes, drivers)
    )
    return selected, names


class _EnvArguments:
    def __init__(self, arguments: str | list[str]) -> None:
        self.raw = arguments.lstrip() if isinstance(arguments, str) else ""
        self.pending = deque(arguments if isinstance(arguments, list) else ())

    def read_word(self, *, split_string: bool = False) -> str | None:
        if self.raw:
            if split_string:
                payload, self.raw = self.raw, ""
                return payload
            word, *remaining = self.raw.split(maxsplit=1)
            self.raw = remaining[0] if remaining else ""
            return word
        return self.pending.popleft() if self.pending else None


def _consume_env_option(option: str, words: _EnvArguments, path: PurePath | str) -> None:
    if option in ("-u", "-C"):
        words.read_word()
    elif option in ("-S", "--split-string"):
        payload = words.read_word(split_string=True) or ""
        try:
            words.pending.extendleft(reversed(shlex.split(payload)))
        except ValueError as error:
            raise GateError(f"{path}: invalid shebang env {option!r} argument: {error}") from error
    else:
        raise GateError(f"{path}: unsupported shebang env option {option!r}")


def _env_operands(arguments: str | list[str], path: PurePath | str) -> Iterator[str]:
    words = _EnvArguments(arguments)
    while (word := words.read_word()) is not None:
        if word == "--":
            yield from iter(words.read_word, None)
            return
        name, separator, _ = word.partition("=")
        if name + separator in ("-i", "--ignore-environment", "-", "--unset=", "--chdir="):
            continue
        if word.startswith("-"):
            _consume_env_option(word, words, path)
        else:
            yield word


def _env_interpreter(arguments: str | list[str], path: PurePath | str = "<shebang>") -> str | None:
    for word in _env_operands(arguments, path):
        if "=" not in word:
            return PurePosixPath(word).name
    return None


def _shebang_interpreter(first_line: str, path: PurePath | str = "<shebang>") -> str | None:
    """Extract the interpreter executable from a bounded script header."""
    if not first_line.startswith("#!"):
        return None
    words = first_line[2:].split(maxsplit=1)
    if not words:
        return None
    name = PurePosixPath(words[0]).name
    if name != _SHEBANG_ENV:
        return name
    return _env_interpreter(words[1] if len(words) == 2 else "", path)


def type_name(mode: int) -> str | None:
    """Describe a filesystem mode in a diagnostic for unsupported entries."""
    return _TYPE_NAMES.get(stat.S_IFMT(mode))


class _InputError(UsageError):
    """A file the gate reads cannot be read safely or completely."""


class ReadRecord:
    """Record the files that opened and then failed to read, whatever their reader made of the failure."""

    def __init__(self) -> None:
        self.failures: list[str] = []
        self._sources: dict[Path, tuple[tuple[int, ...], bytes]] = {}

    def versioned_bytes(self, path: Path) -> tuple[tuple[int, ...], bytes]:
        """Reuse immutable input within this run while its file identity and timestamps agree."""
        status = path.stat()
        version = (status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns)
        previous = self._sources.get(path)
        if previous is not None and previous[0] == version:
            return previous
        content = path.read_bytes()
        self._sources[path] = version, content
        return version, content

    def source_bytes(self, path: Path) -> bytes:
        """Reuse immutable input within this run while its file identity and timestamps agree."""
        return self.versioned_bytes(path)[1]

    @classmethod
    def current(cls) -> ReadRecord:
        """Give the record of the enclosing complete block, or an unkept one outside of it."""
        return _CURRENT_READS.get() or cls()

    def require_complete(self) -> None:
        """Refuse to publish a run in which a file failed to read."""
        if self.failures:
            raise _InputError(self.failures[0])

    @contextlib.contextmanager
    def complete(self) -> Iterator[None]:
        """Make every failed read of the block an input error, also one that a check handled or reworded."""
        token = _CURRENT_READS.set(self)
        cache_token = _STATIC_CACHE.set(StaticCache())
        try:
            try:
                yield
            except GateError as error:
                if self.failures:
                    raise _InputError(self.failures[0]) from error
                raise
            self.require_complete()
        finally:
            _STATIC_CACHE.reset(cache_token)
            _CURRENT_READS.reset(token)


class StaticCache:
    """Hold derived read-only measurements keyed by stat version within one run."""

    def __init__(self) -> None:
        self._dynamic: dict[tuple[str, str, Path, tuple[int, ...]], tuple[DynamicEvaluation, ...]] = {}

    def clear(self) -> None:
        """Discard cached derived results when the working tree may have changed."""
        self._dynamic.clear()

    def dynamic(
        self, path: Path, measurer: str, relative: str,
        measure: Callable[[bytes], list[DynamicEvaluation]],
    ) -> list[DynamicEvaluation]:
        """Reuse dynamic-evaluation results while the file's identity and timestamps agree."""
        version, content = ReadRecord.current().versioned_bytes(path)
        key = (measurer, relative, path, version)
        cached = self._dynamic.get(key)
        if cached is not None:
            return list(cached)
        rows = measure(content)
        self._dynamic[key] = tuple(rows)
        return rows

    @classmethod
    def current(cls) -> StaticCache:
        """Give the active run's static cache, or a fresh unkept one outside a run."""
        return _STATIC_CACHE.get() or cls()


_CURRENT_READS: ContextVar[ReadRecord | None] = ContextVar("current_reads", default=None)
_STATIC_CACHE: ContextVar[StaticCache | None] = ContextVar("static_cache", default=None)


def _read_regular_at(parent: int, name: str, *, path: Path, nonregular: str) -> bytes:
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    try:
        with os.fdopen(handle, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise GateError(nonregular)
            return stream.read()
    except OSError as error:
        message = f"{path}: input: expected a readable file, got {error}"
        ReadRecord.current().failures.append(message)
        raise _InputError(message) from error


def _input_kind(path: Path) -> str:
    """Describe the entry that stands where a regular input file was expected."""
    try:
        mode = path.lstat().st_mode
    except OSError as error:
        return str(error)
    return "a symlink" if stat.S_ISLNK(mode) else f"a {type_name(mode) or 'directory'}"


def _matches_patterns(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


@dataclass(frozen=True)
class Source:
    """Hold a file's detected language and the signals that decide whether it is code."""
    language: str | None
    interpreter: str | None = field(default=None, kw_only=True)
    executable: bool = field(default=False, kw_only=True)
    binary: bool = field(default=False, kw_only=True)
    programming_suffix: str | None = field(default=None, kw_only=True)

    @property
    def code(self) -> bool:
        """Report whether the detected language is a programming language rather than data."""
        return self.language is not None and not _is_data_language(self.language)

    @property
    def code_or_may_be_code(self) -> bool:
        """Report whether the file is code or a signal cannot rule out that it is code."""
        return self.code or self._refusal is not None

    @property
    def _refusal(self) -> str | None:
        """Name the kind of file that may be code when language signals cannot decide."""
        if self.programming_suffix is not None:
            return _SharedSuffixes.refusal(self.programming_suffix)
        if self.interpreter is not None:
            return f"unknown interpreter {self.interpreter!r} may run code"
        if self.executable and not self.binary:
            return "executable file of no known code language may be code"
        return None

    @staticmethod
    def first_line(content: bytes) -> str:
        """Extract a complete interpreter line within the byte limit used by inventory."""
        return content[:_SHEBANG_LIMIT].decode("utf-8", "replace").split("\n", 1)[0]

    @classmethod
    def of_blob(cls, relative: str, content: bytes) -> Source:
        """Classify a regular Git blob by the decision of_file makes for a regular file."""
        return cls._of_regular(cls.first_line(content), PurePosixPath(relative), content[:_SHEBANG_LIMIT])

    @classmethod
    def of_file(cls, path: Path) -> Source:
        """Classify a file by its interpreter, basename, suffix and content, reading link targets."""
        mode = path.lstat().st_mode
        linked_file = stat.S_ISLNK(mode) and path.is_file()
        if stat.S_ISREG(mode) or linked_file:
            target_mode = mode if stat.S_ISREG(mode) else path.stat().st_mode
            first_line = _shebang_line(path)
            with path.open("rb") as content:
                head = content.read(_SHEBANG_LIMIT)
            return cls._of_regular(first_line, path, head, executable=bool(target_mode & 0o111))
        return cls(cls._path_language(path, path.suffix.lower()))

    @classmethod
    def for_file(cls, root: Path, path: str) -> Source:
        """Detect the language of one file of the tree, naming it when it cannot be read."""
        try:
            return cls.of_file(root / path)
        except OSError as error:
            raise GateError(f"cannot read shebang of {path}: {error}") from error

    def file_class(
        self, path: str, *, discovery: tuple[tuple[str, str], ...], gitlink: bool = False,
    ) -> str | None:
        """Name the class the convention places PATH in, or None when it places it in none.

        A file whose content is code is placed in a code class and nowhere else.
        """
        if gitlink:
            return _SUBMODULE_CLASS
        name = PurePosixPath(path)
        if self.code:
            suffix = _TEST_SUFFIX if _is_test_name(name, discovery) else ""
            return f"{self.language}{suffix}"
        if self.code_or_may_be_code:
            return None
        return _non_code_class(name, self.language)

    @staticmethod
    def _path_language(path: PurePath, suffix: str) -> str | None:
        return _LANGUAGE_BY_NAME.get(path.name.lower(), _LANGUAGE_BY_SUFFIX.get(suffix))

    @classmethod
    def path_language(cls, path: str) -> str | None:
        """Detect the language a path's name or suffix assigns without reading content."""
        pure = PurePosixPath(path)
        return cls._path_language(pure, _ProgrammingSuffixes.suffix(pure))

    @classmethod
    def is_test_path(cls, path: str, *, discovery: tuple[tuple[str, str], ...]) -> bool:
        """Report whether PATH is classified as a test file solely from its name and discovery."""
        return _is_test_name(PurePosixPath(path), discovery)

    @staticmethod
    def _interpret(first_line: str, path: PurePosixPath | Path) -> tuple[str | None, str | None]:
        """Return the interpreter language or the unknown interpreter kind of a shebang line."""
        if not first_line.startswith("#!"):
            return None, None
        command = _shebang_interpreter(first_line, path)
        if command is None:
            return None, first_line.strip()
        language = SourceLanguage.of_interpreter(command)
        return (language, None) if language is not None else (None, command)

    @classmethod
    def _of_regular(
        cls, first_line: str, path: PurePosixPath | Path, head: bytes, *, executable: bool = False,
    ) -> Source:
        language, unknown = cls._interpret(first_line, path)
        binary = b"\x00" in head
        if language is not None:
            return cls(language, executable=executable, binary=binary)
        suffix = _ProgrammingSuffixes.suffix(path)
        suffix_language = cls._path_language(path, suffix)
        if _SharedSuffixes.names_other_format(suffix, head) or (
            unknown is not None and _is_data_language(suffix_language)
        ):
            return cls(None, interpreter=unknown, executable=executable, binary=binary)
        if _refused_suffix(suffix, head):
            return cls(
                None, interpreter=unknown, executable=executable, binary=binary,
                programming_suffix=suffix,
            )
        return cls(suffix_language, interpreter=unknown, executable=executable, binary=binary)


def _refused_suffix(suffix: str, head: bytes) -> bool:
    if b"\x00" in head or suffix not in _ProgrammingSuffixes.SUFFIXES:
        return False
    if recognize := _DOCUMENT_READERS.get(suffix):
        return not recognize(head)
    return suffix not in _LANGUAGE_BY_SUFFIX


def _shebang_line(path: Path) -> str:
    with path.open("rb") as stream:
        return Source.first_line(stream.read(_SHEBANG_LIMIT))


_TEST_SUFFIX: Final = "-test"
_TEST_DIRECTORY = re.compile(r"^(?:test|tests)$")
_DOCUMENT_CLASS: Final = "doc"
_CONFIG_CLASS: Final = "config"
_CI_CLASS: Final = "ci"
_FIXTURE_CLASS: Final = "fixture"
_OTHER_CLASS: Final = "other"
_SUBMODULE_CLASS: Final = "submodule"


@dataclass(frozen=True)
class _FileClass:
    """Say what the files of one class of the convention table are; a code class holds one language."""
    description: str
    language: str | None = None
    test: bool = field(default=False, kw_only=True)
    selectable: bool = field(default=True, kw_only=True)

    @property
    def code(self) -> bool:
        """Report whether the class holds source code."""
        return self.language is not None


_DOCUMENT_SUFFIXES: Final = frozenset({
    *_MARKDOWN_SUFFIXES, ".rst", ".org", ".adoc", *_DOCUMENT_READERS,
})
_LEGAL_NAMES: Final = frozenset({"LICENSE", "LICENCE", "COPYING", "NOTICE"})
_DOCUMENT_NAMES: Final = frozenset({"README", *_LEGAL_NAMES})
_CI_DIRECTORY: Final = (".github", "workflows")


def _is_document(path: PurePosixPath) -> bool:
    if path.suffix.lower() in _DOCUMENT_SUFFIXES:
        return True
    return path.name.upper().removesuffix(".TXT") in _DOCUMENT_NAMES


def _in_test_directory(path: PurePosixPath) -> bool:
    return any(_TEST_DIRECTORY.fullmatch(part) for part in path.parts[:-1])


def _non_code_class(path: PurePosixPath, language: str | None) -> str | None:
    if _in_test_directory(path):
        return _FIXTURE_CLASS
    if path.parts[:len(_CI_DIRECTORY)] == _CI_DIRECTORY:
        return _CI_CLASS
    if _is_document(path):
        return _DOCUMENT_CLASS
    if _is_data_language(language) or path.name.startswith("."):
        return _CONFIG_CLASS
    return _OTHER_CLASS


def _is_test_name(path: PurePosixPath, discovery: tuple[tuple[str, str], ...]) -> bool:
    if _in_test_directory(path):
        return True
    if path.suffix == _DISCOVERY_SUFFIX and discovery:
        return any(
            path.is_relative_to(root) and fnmatch.fnmatchcase(path.name, pattern)
            for root, pattern in discovery
        )
    return _matches_patterns(path.name, InventoryClasses.TEST_NAMES)


@dataclass(frozen=True, order=True)
class DynamicEvaluation:
    """Locate one dynamic evaluation construct that static readers cannot inspect."""

    path: str
    line: int
    construct: str


class InventoryClasses(dict[str, str]):
    """Inventory classes and the source languages decided alongside them."""

    DISCOVERY_PATTERN: ClassVar[str] = "test*.py"
    TEST_NAMES: ClassVar = (DISCOVERY_PATTERN, "*_test.py", "conftest.py", "*-test.el", "*-tests.el")
    TABLE: ClassVar[Mapping[str, _FileClass]] = {
        **{
            f"{language}{suffix}": _FileClass(f"{language} {noun}", language, test=bool(suffix))
            for language in SourceLanguage if not language.is_data
            for suffix, noun in (("", "code"), (_TEST_SUFFIX, "tests"))
        },
        _DOCUMENT_CLASS: _FileClass("Documentation and licences"),
        _CONFIG_CLASS: _FileClass("Configuration, lock files and ignore rules"),
        _CI_CLASS: _FileClass("CI workflows"),
        _FIXTURE_CLASS: _FileClass("Data in a test directory", test=True),
        _OTHER_CLASS: _FileClass("Files of no known kind", selectable=False),
        _SUBMODULE_CLASS: _FileClass("Submodules", selectable=False),
    }

    @classmethod
    def is_test(cls, name: str | None) -> bool:
        """Return whether the class belongs to the suite, including its non-code fixtures."""
        return name is not None and cls.TABLE[name].test

    @classmethod
    def is_code(cls, name: str | None) -> bool:
        """Return whether the class holds source code."""
        return name is not None and cls.TABLE[name].code

    def is_document(self, path: str) -> bool:
        """Return whether PATH belongs to the document class outside the TeX family."""
        suffix = PurePosixPath(path).suffix.lower()
        return self.get(path) == _DOCUMENT_CLASS and suffix not in _DOCUMENT_READERS

    def is_markdown(self, path: str) -> bool:
        """Return whether PATH is classified as a Markdown document."""
        return (
            self.get(path) == _DOCUMENT_CLASS
            and PurePosixPath(path).suffix.lower() in _MARKDOWN_SUFFIXES
        )

    @staticmethod
    def is_legal(path: str) -> bool:
        """Return whether PATH names a legal file such as a licence or notice."""
        return PurePosixPath(path).name.upper().removesuffix(".TXT") in _LEGAL_NAMES

    def __init__(
        self, classes: dict[str, str], sources: dict[str, Source], tracked: set[str],
        *, gitlinks: set[str],
    ) -> None:
        super().__init__(classes)
        self.gitlinks = gitlinks
        self._blobs: dict[str, str] = {}
        self.tracked = frozenset(tracked)
        self.code_paths = frozenset(path for path, source in sources.items() if source.code)
        self.tracked_code_paths = self.code_paths & tracked
        self.languages: dict[str, str | None] = {path: source.language for path, source in sources.items()}

    def identify(self, path: str, content: bytes) -> None:
        """Use Git SHA-256 blob names for live inventory bytes, including unstaged changes."""
        self._blobs[path] = _blob_name(content, "sha256")

    def selection_digest(self, paths: list[str]) -> str | None:
        """Identify a sorted selection only when inventory saw every input."""
        if not self._blobs.keys() >= set(paths):
            return None
        pairs = [(path, self._blobs[path]) for path in paths]
        return hashlib.sha256(json.dumps(pairs, separators=(",", ":")).encode()).hexdigest()

    def detected_languages(self) -> dict[str, list[str]]:
        """Group the inventoried source files by their known language."""
        return {
            language: paths for language, paths in partition_languages(self.languages).items()
            if language is not None
        }


class MeasurementUnavailableError(UnsupportedError):
    """The selected language has no driver for a requested measurement."""


def partition_languages[Language: str | None](sources: Mapping[str, Language]) -> dict[Language, list[str]]:
    """Group source paths by their detected language while retaining unclassified inputs."""
    groups: dict[Language, list[str]] = {}
    for path, language in sources.items():
        groups.setdefault(language, []).append(path)
    return groups


def source_languages(root: Path, paths: list[str], classes: dict[str, str]) -> dict[str, str | None]:
    """Return the languages inventory recorded, reading each file when there is no inventory."""
    if not isinstance(classes, InventoryClasses):
        return {path: Source.for_file(root, path).language for path in paths}
    return {path: classes.languages.get(path) for path in paths}


def _reject_special_files(
    root: Path, entries: list[_GitFile]
) -> tuple[list[_GitFile], list[Violation]]:
    kept: list[_GitFile] = []
    violations: list[Violation] = []
    for entry in entries:
        if entry.gitlink:
            kept.append(entry)
            continue
        try:
            kind = type_name((root / entry.path).lstat().st_mode)
        except OSError as error:
            violations.append(Violation.unreadable(
                entry.path, f"{entry.path}: cannot inspect: {error}",
            ))
            continue
        if kind is not None:
            violations.append(_inventory_violation(
                _UNSUPPORTED_FILE, entry.path,
                f"{entry.path}: unsupported file type {kind} (expected a regular file or symlink)",
            ))
            continue
        kept.append(entry)
    return kept, violations


def _known_names(names: Iterable[str]) -> str:
    return ", ".join(names) or "none"


def _inventory_classes(
    inventory: Inventory, entries: list[_GitFile], violations: list[Violation],
) -> tuple[list[str], InventoryClasses]:
    files = []
    tracked = set()
    classes: dict[str, str] = {}
    sources: dict[str, Source] = {}
    gitlinks: set[str] = set()
    for entry in entries:
        relative = entry.path
        files.append(relative)
        if entry.mode is not None:
            tracked.add(relative)
        if entry.gitlink:
            gitlinks.add(relative)
            classes[relative] = _SUBMODULE_CLASS
            continue
        try:
            source = Source.of_file(inventory.root / relative)
        except OSError as error:
            violations.append(Violation.unreadable(
                relative, f"{relative}: cannot read shebang: {error}",
            ))
            continue
        sources[relative] = source
        name = source.file_class(relative, discovery=inventory.config.discovery)
        if name is None:
            reason = source._refusal
            assert reason is not None
            violations.append(_inventory_violation(
                _UNCLASSIFIED_FILE, relative,
                f"{relative}: unclassified ({reason}; move or rename it)",
            ))
        else:
            classes[relative] = name
    return files, InventoryClasses(classes, sources, tracked, gitlinks=gitlinks)


def _unused_module_violations(classes: InventoryClasses, modules: tuple[str, ...]) -> list[Violation]:
    tracked = classes.tracked - classes.gitlinks
    return [
        _inventory_violation(
            _UNUSED_DIRECTORY, module,
            f"module_dirs: unused module directory {module!r} (contains no tracked file)",
        )
        for module in modules
        if not any(path.startswith(f"{module}/") for path in tracked)
    ]


def _size_violation(root: Path, relative: str, max_bytes: int) -> Violation | None:
    try:
        info = (root / relative).lstat()
    except OSError as error:
        return _hygiene_violation(_UNREADABLE_FILE, relative, f"{relative}: cannot measure size: {error}")
    kind = type_name(info.st_mode)
    if kind is not None:
        return _hygiene_violation(
            _UNSUPPORTED_FILE, relative,
            f"{relative}: unsupported file type {kind} (expected a regular file or symlink)",
        )
    if info.st_size > max_bytes:
        return _hygiene_violation(
            _OVERSIZED_FILE, relative, f"{relative}: {info.st_size} bytes exceeds max_bytes {max_bytes}",
        )
    return None


def _size_violations(root: Path, entries: list[_GitFile], max_bytes: int) -> list[Violation]:
    violations = []
    for entry in entries:
        if not entry.gitlink:
            problem = _size_violation(root, entry.path, max_bytes)
            if problem is not None:
                violations.append(problem)
    return violations


@dataclass(frozen=True)
class Inventory:
    """Judge the files of one repository by its policy: their classes and hygiene.

    RULES and HYGIENE_RULES name what the two built-in checks report.
    """
    RULES: ClassVar[tuple[str, ...]] = (
        _UNSUPPORTED_FILE, _UNREADABLE_FILE, _UNCLASSIFIED_FILE, _MISPLACED_CODE, _UNUSED_DIRECTORY,
    )
    HYGIENE_RULES: ClassVar[tuple[str, ...]] = (
        _IGNORED_FILE, _UNREADABLE_FILE, _UNSUPPORTED_FILE, _OVERSIZED_FILE, _FORBIDDEN_PATH,
    )

    root: Path
    config: Config

    def classify(self) -> tuple[list[str], InventoryClasses, list[Violation]]:
        """Enumerate and classify repository paths, returning policy violations and class counts."""
        entries, violations = _reject_special_files(self.root, Repository(self.root).entries())
        files, classes = _inventory_classes(self, entries, violations)
        modules = self.config.module_dirs
        if modules is not None:
            declared = _known_names(map(repr, modules))
            prefixes = tuple(f"{module}/" for module in modules)
            for relative in sorted(classes.code_paths):
                if not relative.startswith(prefixes):
                    violations.append(_inventory_violation(
                        _MISPLACED_CODE, relative,
                        f"{relative}: code file outside declared module directories ({declared})",
                    ))
            violations.extend(_unused_module_violations(classes, modules))
        return files, classes, violations

    def hygiene(self) -> _HygieneResult:
        """Check path types, forbidden paths and file sizes against repository policy."""
        repository, config = Repository(self.root), self.config
        try:
            ignored = repository.records(
                ["ls-files", "-z", "-c", "-i", "--exclude-per-directory=.gitignore"],
                "ignored-file enumeration",
            )
            entries = repository.entries()
        except GateError as error:
            return _HygieneResult([], "", error)
        unexpected = [
            _hygiene_violation(_IGNORED_FILE, path, f"tracked file matches ignore rules: {path}")
            for path in ignored
        ]
        if unexpected:
            return _HygieneResult(unexpected, "")
        violations = _size_violations(self.root, entries, config.max_bytes)
        violations.extend(
            _hygiene_violation(_FORBIDDEN_PATH, entry.path, f"forbidden artifact path: {entry.path}")
            for entry in entries if _matches_patterns(entry.path, config.forbidden_paths)
        )
        return _HygieneResult(violations, f"hygiene: {len(entries)} files within {config.max_bytes} bytes")
