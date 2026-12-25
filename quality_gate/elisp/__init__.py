"""Build the batch Emacs commands that run the helpers in this folder."""
from pathlib import Path

_EMACS = "emacs"
BATCH_PREFIX = (_EMACS, "-Q", "--batch")


def _batch_command(
    helper: Path, form: str, load_path: tuple[str, ...] | None = None,
    setup: tuple[str, ...] = ("--eval", "(setq vc-handled-backends nil)"),
) -> list[str]:
    """Invoke a trusted Lisp helper in a clean batch Emacs, beside its siblings unless given a LOAD_PATH."""
    if load_path is None:
        load_path = (str(helper.parent),)
    directories = [item for directory in load_path for item in ("-L", directory)]
    return [*BATCH_PREFIX, *setup, *directories, "-l", str(helper), "--eval", form]


def api_command() -> list[str]:
    """Read Lisp interfaces with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-api.el"), "(qg-api--main)")


def comments_command() -> list[str]:
    """Scan Lisp comments with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-elisp-comments.el"), "(qg-elisp-comments--main)")


def definitions_command() -> list[str]:
    """Read Lisp definitions with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-definitions.el"), "(qg-definitions--main)")


def graph_command() -> list[str]:
    """Read Lisp module dependencies with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-graph.el"), "(qg-graph--main)")


def mutation_command() -> list[str]:
    """Build Lisp mutation spans with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-elisp-mutation.el"), "(qg-elisp-mutation--main)")


def names_command() -> list[str]:
    """Read Lisp binding names with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-names.el"), "(qg-names--main)")


def shape_command() -> list[str]:
    """Read Lisp function shapes with the batch helper."""
    return _batch_command(Path(__file__).with_name("qg-shape.el"), "(qg-shape-main)")


def complexity_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that measures functions."""
    return _batch_command(Path(__file__).with_name("qg-elisp-complexity.el"), form)


def env_surface_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that finds environment reads."""
    return _batch_command(Path(__file__).with_name("qg-env-surface.el"), form)


def generality_command() -> list[str]:
    """Report the definitions and calls that show unused generality."""
    return _batch_command(Path(__file__).with_name("qg-elisp-generality.el"), "(qg-elisp-generality--main)")


def lint_command(form: str, load_path: tuple[str, ...]) -> list[str]:
    """Evaluate FORM with the helper that compiles files and checks their documentation."""
    return _batch_command(Path(__file__).with_name("qg-elisp-lint.el"), form, load_path or None)


def list_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that reads the positioned forms of each file."""
    return _batch_command(Path(__file__).with_name("qg-elisp-list.el"), form)


def shims_command() -> list[str]:
    """Report the alias definitions of each file."""
    return _batch_command(Path(__file__).with_name("qg-elisp-shims.el"), "(qg-elisp-shims--main)")


def suite_command(form: str, load_path: tuple[str, ...]) -> list[str]:
    """Evaluate FORM with the driver that runs an ERT suite, under no other setting of the gate."""
    return _batch_command(Path(__file__).with_name("qg-elisp-child.el"), form, load_path, setup=())


def surface_owner_command() -> list[str]:
    """Report the programs, file paths and data formats of each file."""
    return _batch_command(
        Path(__file__).with_name("qg-elisp-surface-owner.el"), "(qg-elisp-surface-owner--main)",
    )


def swallowed_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that walks condition handlers and evaluators."""
    return _batch_command(Path(__file__).with_name("qg-elisp-swallowed.el"), form)


def variant_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that reads vocabularies and dispatch."""
    return _batch_command(Path(__file__).with_name("qg-variant.el"), form)
