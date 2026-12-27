"""Repository inspection, source languages, file inventory and hygiene.

The programming-language suffixes are the `programming` entries of github-linguist's
`languages.yml`, taken 2026-12-25, in lower case under the MIT licence.
"""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import os
import re
import shlex
import shutil
import stat
from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import StrEnum
from itertools import islice
from pathlib import Path, PurePath, PurePosixPath
from typing import ClassVar, Final, NamedTuple, TypedDict
from xml.etree import ElementTree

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

_DIFF_OPTIONS: Final = (
    "--no-ext-diff",
    "--no-textconv",
    "--ignore-submodules=none",
    "--no-relative",
    "--no-color",
    "--inter-hunk-context=0",
    "--src-prefix=a/",
    "--dst-prefix=b/",
    "--submodule=short",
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

_TEX_CLASS_SUFFIX = ".cls"
_TEX_STYLE_SUFFIX = ".bst"

@dataclass(frozen=True)
class _HeuristicCondition:
    """Hold the regex patterns that one heuristic condition requires or forbids."""
    pattern: tuple[str, ...] = ()
    named_pattern: str | None = None
    negative_pattern: tuple[str, ...] = ()


@dataclass(frozen=True)
class _HeuristicRule:
    """Name the languages of one rule and the conditions that identify it."""
    languages: tuple[str, ...]
    conditions: tuple[_HeuristicCondition, ...] = ()
    non_code: bool = field(default=False, kw_only=True)


_HEURISTIC_NAMED_PATTERNS: Final = {
    'fortran': ('^(?i:[c*][^abd-z]|      (subroutine|program|end|data)\\s|\\s*!)',),
    'json': ('\\A\\s*[{\\[]',),
    'm68k': (
        '(?im)\\bmoveq(?:\\.l)?\\s+#(?:\\$-?[0-9a-f]{1,3}|%[0-1]{1,8}|-?[0-9]{1,3}),\\s*d[0-7]\\b',
        '(?im)^\\s*move(?:\\.[bwl])?\\s+(?:sr|usp),\\s*[^\\s]+',
        '(?im)^\\s*move\\.[bwl]\\s+.*\\b[ad]\\d',
        '(?im)^\\s*movem\\.[bwl]\\b',
        '(?im)^\\s*move[mp](?:\\.[wl])?\\b',
        '(?im)^\\s*btst\\b',
        '(?im)^\\s*dbra\\b',
    ),
    'perl': (
        '\\buse\\s+(?:strict\\b|v?5\\b)',
        '^\\s*use\\s+(?:constant|overload)\\b',
        '^\\s*(?:\\*|(?:our\\s*)?@)EXPORT\\s*=',
        '^\\s*package\\s+[^\\W\\d]\\w*(?:::\\w+)*\\s*(?:[;{]|\\sv?\\d)',
        '[\\s$][^\\W\\d]\\w*(?::\\w+)*->[a-zA-Z_\\[({]',
    ),
    'raku': ('^\\s*(?:use\\s+v6\\b|\\bmodule\\b|\\b(?:my\\s+)?class\\b)',),
    'vb-class': ('^[ ]*VERSION [0-9]\\.[0-9] CLASS',),
    'vb-form': ('^[ ]*VERSION [0-9]\\.[0-9]{2}',),
}

_HEURISTIC_RULES: Final = {
    '.asc': (
        _HeuristicRule(
            ('Public Key',),
            (
                _HeuristicCondition(pattern=('^(----[- ]BEGIN|ssh-(rsa|dss)) ',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('AsciiDoc',),
            (
                _HeuristicCondition(pattern=('^[=-]+\\s|\\{\\{[A-Za-z]',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('AGS Script',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '^(\\/\\/.+|((import|export)\\s+)?'
                            '(function|int|float|char)\\s+(('
                            'room|repeatedly|on|game)_)?([A'
                            '-Za-z]+[A-Za-z_0-9]+)\\s*[;\\(])'
                        ),
                    ),
                ),
            ),
        ),
    ),
    '.asy': (
        _HeuristicRule(
            ('LTspice Symbol',),
            (
                _HeuristicCondition(pattern=('^SymbolType[ \\t]',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Asymptote',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.bs': (
        _HeuristicRule(
            ('Bikeshed',),
            (
                _HeuristicCondition(
                    pattern=('^(?i:<pre\\s+class)\\s*=\\s*(\'|\\"|\\b)metadata\\b(\'|\\"|\\b)[^>\\r\\n]*>',),
                ),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('BrighterScript',),
            (
                _HeuristicCondition(
                    pattern=(
                        '(?i:^\\s*(?:sub\\s*\\w+\\(.*?\\))|(?::\\s*sub\\(.*?\\))$)',
                        '(?i:^\\s*(end\\ssub)$)',
                        (
                            '(?i:^\\s*(?:function\\s*\\w+\\(.*?'
                            '\\)\\s*as\\s*\\w*)|(?::\\s*function'
                            '\\(.*?\\)\\s*as\\s*\\w*)$)'
                        ),
                        '(?i:^\\s*(end\\sfunction)$)',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('Bluespec BH',),
            (
                _HeuristicCondition(pattern=("^package\\s+[A-Za-z_][A-Za-z0-9_']*(?:\\s*\\(|\\s+where)",)),
            ),
        ),
    ),
    _TEX_STYLE_SUFFIX: (
        _HeuristicRule(
            ('BibTeX Style',),
            (
                _HeuristicCondition(pattern=('ENTRY\\s*\\{',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('BuildStream',),
            (
                _HeuristicCondition(),
            ),
            non_code=True,
        ),
    ),
    _TEX_CLASS_SUFFIX: (
        _HeuristicRule(
            ('Visual Basic 6.0',),
            (
                _HeuristicCondition(named_pattern='vb-class'),
                _HeuristicCondition(
                    pattern=(
                        '^\\s*BEGIN(?:\\r?\\n|\\r)\\s*MultiUse\\s*=.*(?:\\r?\\n|\\r)\\s*Persistable\\s*=',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('VBA',),
            (
                _HeuristicCondition(named_pattern='vb-class'),
            ),
        ),
        _HeuristicRule(
            ('TeX',),
            (
                _HeuristicCondition(pattern=('^\\s*\\\\(?:NeedsTeXFormat|ProvidesClass)\\{',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('ObjectScript',),
            (
                _HeuristicCondition(pattern=('^Class\\s',)),
            ),
        ),
        _HeuristicRule(
            ('OpenEdge ABL',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '(?i)^\\s*(?:end\\s+(?:class|inte'
                            'rface)\\.|(?:class|interface)\\s'
                            '+[a-z_][a-z0-9_#$%&-]*:)'
                        ),
                    ),
                ),
            ),
        ),
    ),
    '.cue': (),
    '.ddl': (),
    '.dsc': (),
    '.dsp': (
        _HeuristicRule(
            ('Microsoft Developer Studio Project',),
            (
                _HeuristicCondition(pattern=('# Microsoft Developer Studio Generated Build File',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Faust',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '\\bprocess\\s*[(=]|\\b(library|im'
                            'port)\\s*\\(\\s*"|\\bdeclare\\s+(na'
                            'me|version|author|copyright|li'
                            'cense)\\s+"'
                        ),
                    ),
                ),
            ),
        ),
    ),
    '.for': (
        _HeuristicRule(
            ('Forth',),
            (
                _HeuristicCondition(pattern=('^: ',)),
            ),
        ),
        _HeuristicRule(
            ('Fortran',),
            (
                _HeuristicCondition(named_pattern='fortran'),
            ),
        ),
    ),
    '.fr': (
        _HeuristicRule(
            ('Forth',),
            (
                _HeuristicCondition(pattern=('^(: |also |new-device|previous )',)),
            ),
        ),
        _HeuristicRule(
            ('Frege',),
            (
                _HeuristicCondition(pattern=('^\\s*(import|module|package|data|type) ',)),
            ),
        ),
        _HeuristicRule(
            ('Text',),
            (
                _HeuristicCondition(),
            ),
            non_code=True,
        ),
    ),
    '.frm': (
        _HeuristicRule(
            ('VBA',),
            (
                _HeuristicCondition(named_pattern='vb-form'),
                _HeuristicCondition(pattern=('^\\s*Begin\\s+\\{[0-9A-Z\\-]*\\}\\s?',)),
            ),
        ),
        _HeuristicRule(
            ('Visual Basic 6.0',),
            (
                _HeuristicCondition(named_pattern='vb-form'),
                _HeuristicCondition(pattern=('^\\s*Begin\\s+VB\\.Form\\s+',)),
            ),
        ),
        _HeuristicRule(
            ('INI',),
            (
                _HeuristicCondition(pattern=('\\ATYPE=VIEW',)),
            ),
            non_code=True,
        ),
    ),
    '.gml': (
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('(?i:^\\s*(<\\?xml|xmlns))',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Graph Modeling Language',),
            (
                _HeuristicCondition(pattern=('(?i:^\\s*(graph|node)\\s+\\[$)',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Gerber Image',),
            (
                _HeuristicCondition(pattern=('^[DGMT][0-9]{2}\\*$',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Game Maker Language',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.gst': (),
    '.gts': (
        _HeuristicRule(
            ('Gerber Image',),
            (
                _HeuristicCondition(pattern=('^G0.',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Glimmer TS',),
            (
                _HeuristicCondition(negative_pattern=('^G0.',)),
            ),
        ),
    ),
    '.ice': (
        _HeuristicRule(
            ('JSON',),
            (
                _HeuristicCondition(named_pattern='json'),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Slice',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.inc': (
        _HeuristicRule(
            ('Motorola 68K Assembly',),
            (
                _HeuristicCondition(named_pattern='m68k'),
            ),
        ),
        _HeuristicRule(
            ('PHP',),
            (
                _HeuristicCondition(pattern=('^<\\?(?:php)?',)),
            ),
        ),
        _HeuristicRule(
            ('SourcePawn',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '^public\\s+(?:SharedPlugin(?:\\s'
                            '+|:)__pl_\\w+\\s*=(?:\\s*\\{)?|(?:'
                            'void\\s+)?__pl_\\w+_SetNTVOption'
                            'al\\(\\)(?:\\s*\\{)?)'
                        ),
                        '^methodmap\\s+\\w+\\s+<\\s+\\w+',
                        '^\\s*MarkNativeAsOptional\\s*\\(',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('NASL',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '^\\s*include\\s*\\(\\s*(?:"|\')[\\\\/'
                            '\\w\\-\\.:\\s]+\\.(?:nasl|inc)\\s*(?'
                            ':"|\')\\s*\\)\\s*;'
                        ),
                        (
                            '^\\s*(?:global|local)_var\\s+(?:'
                            '\\w+(?:\\s*=\\s*[\\w\\-"\']+)?\\s*)(?'
                            ':,\\s*\\w+(?:\\s*=\\s*[\\w\\-"\']+)?\\'
                            's*)*\\s*;'
                        ),
                        '^\\s*namespace\\s+\\w+\\s*\\{',
                        '^\\s*object\\s+\\w+\\s*(?:extends\\s+\\w+(?:::\\w+)?)?\\s*\\{',
                        '^\\s*(?:public\\s+|private\\s+|\\s*)function\\s+\\w+\\s*\\([\\w\\s,]*\\)\\s*\\{',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('POV-Ray SDL',),
            (
                _HeuristicCondition(pattern=('^\\s*#(declare|local|macro|while)\\s',)),
            ),
        ),
        _HeuristicRule(
            ('Pascal',),
            (
                _HeuristicCondition(
                    pattern=(
                        '(?i:^\\s*\\{\\$(?:mode|ifdef|undef|define)[ ]+[a-z0-9_]+\\})',
                        '^\\s*end[.;]\\s*$',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('BitBake',),
            (
                _HeuristicCondition(pattern=('^inherit(\\s+[\\w.-]+)+\\s*$',)),
            ),
        ),
        _HeuristicRule(
            ('Assembly',),
            (
                _HeuristicCondition(pattern=('^(?i)[^"m]*mov\\s+[^\\s]+,', '^\\s+(?i)db\\s+[a-z\\d]')),
            ),
        ),
    ),
    '.ks': (),
    '.l': (
        _HeuristicRule(
            ('Common Lisp',),
            (
                _HeuristicCondition(pattern=('\\(def(un|macro)\\s',)),
            ),
        ),
        _HeuristicRule(
            ('Lex',),
            (
                _HeuristicCondition(pattern=('^(%[%{}]xs|<.*>)',)),
            ),
        ),
        _HeuristicRule(
            ('Roff',),
            (
                _HeuristicCondition(pattern=('^\\.[A-Za-z]{2}(\\s|$)',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('PicoLisp',),
            (
                _HeuristicCondition(pattern=('^\\((de|class|rel|code|data|must)\\s',)),
            ),
        ),
    ),
    '.mc': (
        _HeuristicRule(
            ('Win32 Message File',),
            (
                _HeuristicCondition(pattern=('(?i)^[ \\t]*(\\/\\*\\s*)?MessageId=|^\\.$',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('M4',),
            (
                _HeuristicCondition(pattern=("^dnl|^divert\\((?:-?\\d+)?\\)|^\\w+\\(`[^\\r\\n]*?'[),]",)),
            ),
        ),
        _HeuristicRule(
            ('Monkey C',),
            (
                _HeuristicCondition(pattern=('\\b(?:using|module|function|class|var)\\s+\\w',)),
            ),
        ),
    ),
    '.mm': (),
    '.mod': (
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('<!ENTITY ',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('NMODL',),
            (
                _HeuristicCondition(pattern=('\\b(NEURON|INITIAL|UNITS)\\b',)),
            ),
        ),
        _HeuristicRule(
            ('Modula-2',),
            (
                _HeuristicCondition(pattern=('^\\s*(?i:MODULE|END) [\\w\\.]+;',)),
            ),
        ),
        _HeuristicRule(
            ('Linux Kernel Module', 'AMPL'),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.mojo': (
        _HeuristicRule(
            ('Mojo',),
            (
                _HeuristicCondition(pattern=('^\\s*(alias|def|from|fn|import|struct|trait)\\s',)),
            ),
        ),
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('^\\s*<\\?xml',)),
            ),
            non_code=True,
        ),
    ),
    '.ms': (
        _HeuristicRule(
            ('Roff',),
            (
                _HeuristicCondition(pattern=("^[.'][A-Za-z]{2}(\\s|$)",)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Unix Assembly',),
            (
                _HeuristicCondition(negative_pattern=('/\\*',)),
                _HeuristicCondition(pattern=('^\\s*\\.(?:include\\s|globa?l\\s|[A-Za-z][_A-Za-z0-9]*:)',)),
            ),
        ),
        _HeuristicRule(
            ('MiniScript',),
            (
                _HeuristicCondition(
                    pattern=('^\\s*\\bend (?:function|while|if|for)\\b|\\s\\b(?:isa)\\b\\s',),
                ),
            ),
        ),
        _HeuristicRule(
            ('MAXScript',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.msg': (
        _HeuristicRule(
            ('OMNeT++ MSG',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '^cplusplus\\(?[\\S]*\\)?[\\s]*\\{?\\'
                            '{?|^namespace[\\s]+([^.\\s]*\\.)*'
                            '[^.\\s]*;|^struct[\\s]+[\\S]+|^me'
                            'ssage[\\s]+[\\S]+(extends )?[\\S]'
                            '*[\\s]*|^packet[\\s]+[\\S]+|^clas'
                            's[\\s]+[\\S]+(extends )?[\\S]*[\\s'
                            ']*|^enum[\\s]+[\\S]+|^import ([^'
                            '.\\s]*\\.)*[^.\\s]*;'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('ROS Interface',),
            (
                _HeuristicCondition(
                    pattern=('(?i)^[a-z]\\w*(?:\\/[a-z]\\w*)?(?:<=\\d+)?(?:\\[(?:<=\\d+)?\\])?\\s+\\w+\\b',),
                ),
                _HeuristicCondition(negative_pattern=('^\\s*[^\\s@#\\w-]',)),
            ),
            non_code=True,
        ),
    ),
    '.n': (
        _HeuristicRule(
            ('Roff',),
            (
                _HeuristicCondition(pattern=("^[.']",)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Nemerle',),
            (
                _HeuristicCondition(pattern=('^(module|namespace|using)\\s',)),
            ),
        ),
    ),
    '.nb': (),
    '.ncl': (
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('^\\s*<\\?xml\\s+version',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Gerber Image',),
            (
                _HeuristicCondition(pattern=('^[DGMT][0-9]{2}\\*(?:\\r?\\n|\\r)',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Nickel',),
            (
                _HeuristicCondition(
                    pattern=(
                        '^let(?:\\srec)?(?:\\s[a-zA-Z_][a-zA-Z0-9_]*)?',
                        '^import\\s"[^"]+"\\s+as\\s',
                        'std\\.[a-zA-Z_][a-zA-Z0-9_]*\\.',
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('Text',),
            (
                _HeuristicCondition(pattern=('THE_TITLE',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('NCL',),
            (
                _HeuristicCondition(pattern=('^load "', '^begin$', '[0-9]\\.$', '^;')),
            ),
        ),
    ),
    '.nl': (
        _HeuristicRule(
            ('NL',),
            (
                _HeuristicCondition(pattern=('^(b|g)[0-9]+ ',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('NewLisp',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.nr': (
        _HeuristicRule(
            ('Roff',),
            (
                _HeuristicCondition(pattern=('^\\.',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Noir',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.odin': (
        _HeuristicRule(
            ('Object Data Instance Notation',),
            (
                _HeuristicCondition(pattern=('(?:^|<)\\s*[A-Za-z0-9_]+\\s*=\\s*<',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Odin',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            'package\\s+\\w+|\\b(?:im|ex)port\\'
                            's*"[\\w:./]+"|\\w+\\s*::\\s*(?:pro'
                            'c|struct)\\s*\\(|^\\s*//\\s'
                        ),
                    ),
                ),
            ),
        ),
    ),
    '.pbt': (),
    '.pc': (
        _HeuristicRule(
            ('Pro*C',),
            (
                _HeuristicCondition(pattern=('^\\s*EXEC\\s+SQL\\s',)),
            ),
        ),
        _HeuristicRule(
            ('pkg-config',),
            (
                _HeuristicCondition(pattern=('^Name:[ \\t]+\\S',)),
                _HeuristicCondition(pattern=('^Description:[ \\t]+\\S',)),
                _HeuristicCondition(pattern=('^Version:[ \\t]+\\S',)),
            ),
            non_code=True,
        ),
    ),
    '.pkl': (
        _HeuristicRule(
            ('Pkl',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '\\A[ \\t-\\r]*(?:(?://[^\\r\\n]*(?:'
                            '\\r\\n?|\\n)|/\\*(?:[^*]|\\*+[^*/])'
                            '*\\*+/)[ \\t-\\r]*)*(?:(?:module|'
                            'import|amends|extends|class|ty'
                            'pealias|function|external|abst'
                            'ract|open|local|hidden|fixed|c'
                            'onst)\\b|@|(?:[a-z_$][A-Za-z0-9'
                            '_$]*|`[^`\\r\\n]+`)[ \\t-\\r]*(?:='
                            '|\\{|:))'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('Pickle',),
            (
                _HeuristicCondition(),
            ),
            non_code=True,
        ),
    ),
    '.pluginspec': (),
    '.pm': (
        _HeuristicRule(
            ('Perl',),
            (
                _HeuristicCondition(negative_pattern=('^\\s*use\\s+v6\\b',)),
                _HeuristicCondition(named_pattern='perl'),
            ),
        ),
        _HeuristicRule(
            ('Raku',),
            (
                _HeuristicCondition(named_pattern='raku'),
            ),
        ),
        _HeuristicRule(
            ('X PixMap',),
            (
                _HeuristicCondition(pattern=('^\\s*\\/\\* XPM \\*\\/',)),
            ),
            non_code=True,
        ),
    ),
    '.prc': (),
    '.pro': (
        _HeuristicRule(
            ('Proguard',),
            (
                _HeuristicCondition(
                    pattern=('^-(include\\b.*\\.pro$|keep\\b|keepclassmembers\\b|keepattributes\\b)',),
                ),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Prolog',),
            (
                _HeuristicCondition(pattern=('^[^\\[#]+:-',)),
            ),
        ),
        _HeuristicRule(
            ('INI',),
            (
                _HeuristicCondition(pattern=('last_client=',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('QMake',),
            (
                _HeuristicCondition(pattern=('HEADERS',)),
                _HeuristicCondition(pattern=('SOURCES',)),
            ),
        ),
        _HeuristicRule(
            ('IDL',),
            (
                _HeuristicCondition(pattern=('^\\s*(?i:function|pro|compile_opt) \\w[ \\w,:]*$',)),
            ),
        ),
    ),
    '.res': (
        _HeuristicRule(
            ('ReScript',),
            (
                _HeuristicCondition(
                    pattern=('^\\s*(let|module|type)\\s+\\w*\\s+=\\s+', '^\\s*(?:include|open)\\s+\\w+\\s*$'),
                ),
            ),
        ),
    ),
    '.rs': (
        _HeuristicRule(
            ('Rust',),
            (
                _HeuristicCondition(pattern=('^(use |fn |mod |pub |macro_rules|impl|#!?\\[)',)),
            ),
        ),
        _HeuristicRule(
            ('RenderScript',),
            (
                _HeuristicCondition(pattern=('#include|#pragma\\s+(rs|version)|__attribute__',)),
            ),
        ),
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('^\\s*<\\?xml',)),
            ),
            non_code=True,
        ),
    ),
    '.scd': (
        _HeuristicRule(
            ('SuperCollider',),
            (
                _HeuristicCondition(pattern=('(?i:\\^(this|super)\\.|^\\s*(~\\w+\\s*=\\.|SynthDef\\b))',)),
            ),
        ),
        _HeuristicRule(
            ('Markdown',),
            (
                _HeuristicCondition(pattern=('^#+\\s+(NAME|SYNOPSIS|DESCRIPTION)',)),
            ),
            non_code=True,
        ),
    ),
    '.sch': (
        _HeuristicRule(
            ('KiCad Schematic',),
            (
                _HeuristicCondition(
                    pattern=(
                        '\\AEESchema Schematic File Version[ \\t]+[0-9]+[ \\t]*(?:\\r?\\n|\\r|\\z)',
                        '\\Av[ \\t]+[0-9]{8}[ \\t]+[0-9]+[ \\t]*(?:\\r?\\n|\\r|\\z)',
                    ),
                ),
            ),
            non_code=True,
        ),
    ),
    '.scm': (
        _HeuristicRule(
            ('Tree-sitter Query',),
            (
                _HeuristicCondition(
                    pattern=(
                        '\\(#[\\w-]+[!\\?]',
                        '(?:[\\)\\]]\\s*[\\*\\+\\?](?:\\s|$))',
                        '(?:^\\s*\\w+:\\s*[\\(\\[\\"])',
                        '\\(#(?:set!|(?:not-)?(?:any-of|match)\\?)',
                        '@[\\w.-]+(?:\\)\\s|$)',
                    ),
                    negative_pattern=('\\([+\\-:<>\\/=~\\)]',),
                ),
            ),
        ),
        _HeuristicRule(
            ('Scheme',),
            (
                _HeuristicCondition(
                    pattern=(
                        "(?:'[\\(\\*#]|\\w->\\w|\\.\\.\\.[\\s\\)]|\\([+\\-:<>\\/=~\\)]|~>|[#`]\\(|#:\\w)",
                        '^\\s*\\((?:define\\*?|import|library|lambda)',
                    ),
                    negative_pattern=(
                        '\\(#[\\w-]+[!\\?]',
                        '(?:[\\)\\]]\\s*[\\*\\+\\?](?:\\s|$))',
                        '@[\\w.-]+(?:\\)\\s|$)',
                    ),
                ),
            ),
        ),
    ),
    '.sip': (
        _HeuristicRule(
            ('Quartus Simulation IP',),
            (
                _HeuristicCondition(pattern=('^[ \\t]*set_global_assignment\\b',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('SIP',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.sol': (
        _HeuristicRule(
            ('Solidity',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '\\bpragma\\s+solidity\\b|\\b(?:abs'
                            'tract\\s+)?contract\\s+[a-zA-Z$_'
                            '][a-zA-Z0-9$_]*(?:\\s+is\\s+(?:['
                            'a-zA-Z0-9$_][^\\{]*?)?)?\\s*\\{'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('Gerber Image',),
            (
                _HeuristicCondition(pattern=('^[DGMT][0-9]{2}\\*(?:\\r?\\n|\\r)',)),
            ),
            non_code=True,
        ),
    ),
    '.spec': (
        _HeuristicRule(
            ('RPM Spec',),
            (
                _HeuristicCondition(pattern=('^[ \\t]*(?i:Name):[ \\t]*[^ \\t\\r\\n]',)),
                _HeuristicCondition(pattern=('^[ \\t]*(?i:Version|Release):[ \\t]*[^ \\t\\r\\n]',)),
                _HeuristicCondition(
                    pattern=('^[ \\t]*%(?:description|prep|build|install|files|changelog)(?:[ \\t]|\\r?$)',),
                ),
            ),
            non_code=True,
        ),
    ),
    '.sql': (
        _HeuristicRule(
            ('PLpgSQL',),
            (
                _HeuristicCondition(
                    pattern=("(?i:^\\\\i\\b|^\\s*DO\\s+\\$|LANGUAGE\\s+'?plpgsql'?|BEGIN(\\s+WORK)?\\s*;)",),
                ),
            ),
        ),
        _HeuristicRule(
            ('SQLPL',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '(?i:ALTER\\s+MODULE|MODE\\s+DB2S'
                            'QL|\\bSYS(CAT|PROC)\\.|ASSOCIATE'
                            '\\s+RESULT\\s+SET|\\bEND!\\s*$)'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('PLSQL',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '(?i:\\$\\$PLSQL_|XMLTYPE|systime'
                            'stamp|\\.nextval|CONNECT\\s+BY|A'
                            'UTHID\\s+(DEFINER|CURRENT_USER)'
                            '|constructor\\W+function)'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('TSQL',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '(?i:^\\s*GO\\b|BEGIN(\\s+TRY|\\s+C'
                            'ATCH)|OUTPUT\\s+INSERTED|DECLAR'
                            'E\\s+@|\\[dbo\\])'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('SQL',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.ss': (),
    '.st': (
        _HeuristicRule(
            ('StringTemplate',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '\\$\\w+[($]|.!\\s*.+?\\s*!.|<!\\s*.'
                            '+?\\s*!>|\\[!\\s*.+\\s*!\\]|\\{!\\s*.'
                            '+?\\s*!\\}'
                        ),
                    ),
                ),
            ),
        ),
        _HeuristicRule(
            ('Smalltalk',),
            (
                _HeuristicCondition(
                    pattern=(
                        (
                            '\\A\\s*[\\[{(^"\'\\w#]|[a-zA-Z_]\\w*'
                            '\\s*:=\\s*[a-zA-Z_]\\w*|class\\s*>'
                            '>\\s*[a-zA-Z_]\\w*|^[a-zA-Z_]\\w*'
                            '\\s+[a-zA-Z_]\\w*:|^Class\\s*\\{|i'
                            'f(?:True|False):\\s*\\['
                        ),
                    ),
                ),
            ),
        ),
    ),
    '.star': (
        _HeuristicRule(
            ('STAR',),
            (
                _HeuristicCondition(pattern=('^loop_\\s*$',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Starlark',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.sw': (
        _HeuristicRule(
            ('Sway',),
            (
                _HeuristicCondition(pattern=('^\\s*(?:(?:abi|dep|fn|impl|mod|pub|trait)\\s|#\\[)',)),
            ),
        ),
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('^\\s*<\\?xml\\s+version',)),
            ),
            non_code=True,
        ),
    ),
    '.tact': (
        _HeuristicRule(
            ('JSON',),
            (
                _HeuristicCondition(pattern=('\\A\\s*\\{\\"',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Tact',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.tl': (
        _HeuristicRule(
            ('Teal',),
            (
                _HeuristicCondition(pattern=('--.*',)),
                _HeuristicCondition(pattern=('\\b(local|function|end|record|interface|enum)\\b',)),
            ),
        ),
        _HeuristicRule(
            ('Type Language',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.tpl': (
        _HeuristicRule(
            ('Go Template',),
            (
                _HeuristicCondition(pattern=('\\{\\{-?\\s*(\\`?\\"\\\\?\\"?|\\/\\*\\s|\\w*)\\b',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Smarty',),
            (
                _HeuristicCondition(pattern=('(\\A|[^{])\\{(\\*\\s|\\$|\\/)?\\w*\\b',)),
            ),
            non_code=True,
        ),
    ),
    '.ts': (
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('<TS\\b',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('TypeScript',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.tsp': (
        _HeuristicRule(
            ('TypeSpec',),
            (
                _HeuristicCondition(
                    pattern=('^(import|using|namespace|interface|op|model|scalar|alias|union|enum)\\s',),
                ),
            ),
        ),
        _HeuristicRule(
            ('TSPLIB data',),
            (
                _HeuristicCondition(
                    pattern=('^(NAME|TYPE|DIMENSION|EDGE_WEIGHT_TYPE|EDGE_WEIGHT_FORMAT)\\s*:',),
                ),
            ),
            non_code=True,
        ),
    ),
    '.tsx': (
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(pattern=('(?i:^\\s*<\\?xml\\s+version)',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('TSX',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.typ': (
        _HeuristicRule(
            ('Typst',),
            (
                _HeuristicCondition(pattern=('^#(import|show|let|set)',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('XML',),
            (
                _HeuristicCondition(),
            ),
            non_code=True,
        ),
    ),
    '.wlt': (
        _HeuristicRule(
            ('Unity3D Asset',),
            (
                _HeuristicCondition(pattern=('^%TAG !u! tag:unity3d\\.com,',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Wolfram Language',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
    '.workflow': (),
    '.x': (
        _HeuristicRule(
            ('DirectX 3D File',),
            (
                _HeuristicCondition(pattern=('^xof 030(2|3)(?:txt|bin|tzip|bzip)\\b',)),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('RPC',),
            (
                _HeuristicCondition(
                    pattern=('\\b(program|version)\\s+\\w+\\s*\\{|\\bunion\\s+\\w+\\s+switch\\s*\\(',),
                ),
            ),
        ),
        _HeuristicRule(
            ('Logos',),
            (
                _HeuristicCondition(pattern=('^%(end|ctor|hook|group)\\b',)),
            ),
        ),
        _HeuristicRule(
            ('Linker Script',),
            (
                _HeuristicCondition(pattern=('OUTPUT_ARCH\\(|OUTPUT_FORMAT\\(|SECTIONS',)),
            ),
        ),
    ),
    '.yy': (
        _HeuristicRule(
            ('JSON',),
            (
                _HeuristicCondition(named_pattern='json'),
            ),
            non_code=True,
        ),
        _HeuristicRule(
            ('Yacc',),
            (
                _HeuristicCondition(),
            ),
        ),
    ),
}


_TEX_SUFFIXES: Final = (
    ".tex", ".aux", ".bbx", ".cbx", _TEX_CLASS_SUFFIX, ".dtx", ".ins", ".lbx", ".ltx",
    ".mkii", ".mkiv", ".mkvi", ".sty", ".toc", ".bib", _TEX_STYLE_SUFFIX,
)
_TEX_OPENING = re.compile(
    rb"\\[A-Za-z@]+|(?i:ENTRY|FUNCTION|MACRO|EXECUTE|ITERATE|REVERSE|INTEGERS|STRINGS)\s*\{"
)


def _tex_document(content: bytes) -> bool:
    """Recognize a control word or a braced style command before any other material."""
    lines = (
        line.removeprefix(b"\xef\xbb\xbf").partition(b"%")[0].strip()
        for line in content.splitlines()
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
    MARKDOWN = "markdown", (".md",)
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


def _patterns_match(patterns: tuple[str, ...], text: str) -> bool:
    """Report whether any heuristic PATTERN in PATTERNS matches TEXT."""
    return any(
        re.compile(
            (
                "(?i)" + pattern.replace("(?i)", "")
                if "(?i)" in pattern
                else pattern
            ).replace(r"\z", r"\Z"),
            re.MULTILINE,
        ).search(text)
        for pattern in patterns
    )


def _condition_matches(condition: _HeuristicCondition, text: str) -> bool:
    """Report whether TEXT satisfies every positive and no negative part of CONDITION."""
    positives = condition.pattern + (
        _HEURISTIC_NAMED_PATTERNS[condition.named_pattern]
        if condition.named_pattern is not None
        else ()
    )
    if positives and not _patterns_match(positives, text):
        return False
    return not _patterns_match(condition.negative_pattern, text) and bool(
        positives or condition.negative_pattern
    )


def _heuristic_match(suffix: str, head: bytes) -> tuple[str, ...] | None:
    """Name the languages of the first decisive non-code heuristic rule for SUFFIX in HEAD."""
    text = head.decode("utf-8-sig", "replace")
    for rule in _HEURISTIC_RULES.get(suffix, ()):
        if all(_condition_matches(condition, text) for condition in rule.conditions):
            return rule.languages if rule.non_code else None
    return None


def _shared_kinds(suffix: str) -> tuple[str, ...]:
    """List the language kinds considered for a shared SUFFIX, including JSON and XML."""
    kinds = tuple(
        dict.fromkeys(language for rule in _HEURISTIC_RULES[suffix] for language in rule.languages)
    )
    return kinds + tuple(kind for kind in ("JSON", "XML") if kind not in kinds)


def _json_document(head: bytes) -> bool:
    """Recognize a complete JSON document in the bounded file HEAD."""
    try:
        load_json(head.decode("utf-8-sig", "replace"))
    except (ValueError, RecursionError):
        return False
    return True


def _xml_document(head: bytes) -> bool:
    """Recognize a complete XML document in the bounded file HEAD."""
    try:
        ElementTree.fromstring(head)
    except ElementTree.ParseError:
        return False
    return True


def _data_language(language: str) -> str | None:
    """Return the recognized data language spelling of LANGUAGE, or None for an unnamed format."""
    candidate = language.lower()
    return candidate if _is_data_language(candidate) else None


def _shared_suffix_language(
    suffix: str, head: bytes, suffix_language: str | None,
) -> tuple[str | None, bool]:
    """Decide a shared SUFFIX from HEAD, returning its language and whether it stays refused."""
    if _json_document(head):
        return _data_language("JSON"), False
    if _xml_document(head):
        return _data_language("XML"), False
    if suffix in _DOCUMENT_READERS:
        return (
            (suffix_language, False)
            if _DOCUMENT_READERS[suffix](head)
            else (None, True)
        )
    matched = _heuristic_match(suffix, head)
    if matched is not None:
        return _data_language(matched[0]), False
    return None, True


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
            return self.run(["rev-parse", "--show-toplevel"], "git rev-parse").stdout_text.strip()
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
        position = 0
        while args[position].startswith("-"):
            position += 2 if args[position] in {"-c", "-C"} else 1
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

    def _run_git(
        self, args: list[str], what: str, *, expected: tuple[int, ...] = (0,),
    ) -> RunResult:
        worktree = args[0] not in {"init", "clone"} and os.path.lexists(self.root / ".git")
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
            *(["--work-tree", str(self.root.absolute())] if worktree else []),
            *args,
        ]
        launch = run if self.execute is None else self.execute
        with Scratch.shared_answer():
            result = launch(argv, env=self.env, limits=self.limits)
        outcome = ExecutionOutcome.from_execution(result.execution)
        if outcome.completed and result.returncode in expected:
            return result
        detail = _git_failure_detail(result, expected)
        raise GitInspectionError(f"{what} failed: {detail}", argv, result=result)

    def records(self, args: list[str], what: str) -> list[str]:
        """List the NUL-delimited records Git prints, with surrogate escapes for non-UTF-8 names."""
        raw = self.run(args, what).stdout
        return [record for record in raw.decode("utf-8", "surrogateescape").split("\0") if record]

    def commit(self, value: str) -> tuple[str | None, str]:
        """Give the commit VALUE names, and why it does not when it names none."""
        checked = self.run(
            ["rev-parse", "--verify", "--quiet", "--end-of-options", f"{value}^{{commit}}"],
            f"git rev-parse for {value!r}", expected=(0, 1),
        )
        if checked.returncode == 1:
            return None, "got no such revision"
        return checked.stdout_text.strip(), ""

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
    return hashlib.new(algorithm, f"blob {len(content)}\0".encode() + content).hexdigest()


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
        try:
            try:
                yield
            except GateError as error:
                if self.failures:
                    raise _InputError(self.failures[0]) from error
                raise
            self.require_complete()
        finally:
            _CURRENT_READS.reset(token)


_CURRENT_READS: ContextVar[ReadRecord | None] = ContextVar("current_reads", default=None)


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
            if self.programming_suffix in _HEURISTIC_RULES:
                kinds = ", ".join(_shared_kinds(self.programming_suffix))
                return (
                    f"programming language suffix {self.programming_suffix} is shared; "
                    f"considered {kinds}; content identifies no readable format"
                )
            return f"programming language suffix {self.programming_suffix} has no reader"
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
        head = content[:_SHEBANG_LIMIT]
        return cls._of_regular(cls.first_line(head), PurePosixPath(relative), head)

    @classmethod
    def of_file(cls, path: Path) -> Source:
        """Classify a file by its interpreter, basename, suffix and content, reading link targets."""
        mode = path.lstat().st_mode
        linked_file = stat.S_ISLNK(mode) and path.is_file()
        if stat.S_ISREG(mode) or linked_file:
            target_mode = mode if stat.S_ISREG(mode) else path.stat().st_mode
            first_line = _shebang_line(path)
            head = _read_head(path)
            return cls._of_regular(
                first_line, path, head, executable=bool(target_mode & 0o111),
            )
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
        if unknown is not None and _is_data_language(suffix_language):
            return cls(None, interpreter=unknown, executable=executable, binary=binary)
        outcome_language: str | None
        programming_suffix: str | None
        if binary:
            outcome_language, programming_suffix = suffix_language, None
        else:
            outcome_language, programming_suffix = _suffix_outcome(suffix, suffix_language, head)
        return cls(
            outcome_language, interpreter=unknown, executable=executable, binary=binary,
            programming_suffix=programming_suffix,
        )


def _suffix_outcome(
    suffix: str, suffix_language: str | None, head: bytes,
) -> tuple[str | None, str | None]:
    """Return the suffix language and any refused programming suffix for HEAD."""
    if suffix in _HEURISTIC_RULES:
        language, refused = _shared_suffix_language(suffix, head, suffix_language)
        return (None, suffix) if refused else (language, None)
    if suffix in _ProgrammingSuffixes.SUFFIXES and suffix not in _LANGUAGE_BY_SUFFIX:
        return None, suffix
    return suffix_language, None


def _read_head(path: Path) -> bytes:
    with path.open("rb") as stream:
        return stream.read(_SHEBANG_LIMIT)


def _shebang_line(path: Path) -> str:
    return Source.first_line(_read_head(path))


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


_DOCUMENT_SUFFIXES: Final = frozenset({".md", ".rst", ".org", ".adoc", *_DOCUMENT_READERS})
_DOCUMENT_NAMES: Final = frozenset({"README", "LICENSE", "LICENCE", "COPYING", "NOTICE"})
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

    def __init__(
        self, classes: dict[str, str], sources: dict[str, Source], tracked: set[str],
        *, gitlinks: set[str],
    ) -> None:
        super().__init__(classes)
        self.gitlinks = gitlinks
        self.tracked = frozenset(tracked)
        self.code_paths = frozenset(path for path, source in sources.items() if source.code)
        self.tracked_code_paths = self.code_paths & tracked
        self.languages: dict[str, str | None] = {path: source.language for path, source in sources.items()}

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
