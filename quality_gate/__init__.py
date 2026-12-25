"""The code-quality-gate implementation package.

The core is standard-library Python. Policy loading and validation live in
policy.py; repository enumeration, inventory and hygiene in files.py; pinned
tool locks and installation in tools.py. The threshold evaluation of measured findings lives in
thresholds.py. Adapters measure their subjects and the core decides: clones.py owns jscpd
evidence, python_tests.py and covrun.py run tests under the pinned coverage wheel,
coverage_tool.py loads and combines its data, and the CRAP language drivers report per-function
complexity, points and hits for the shared CRAP check in crap.py. checks.py runs the adapters,
gate_result.py computes the decision, identity.py owns
the run identity, and cli.py holds the command line. qg.py is only the entry point.
"""

__all__ = ("main",)


def main(argv: list[str] | None = None) -> int:
    """Run a gate command."""
    from .cli import main as run
    return run(argv)
