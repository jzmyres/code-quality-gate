"""Build the batch Emacs commands that run the helpers in this folder."""
from pathlib import Path

EMACS = "emacs"
BATCH_PREFIX = (EMACS, "-Q", "--batch")


def _batch_command(helper: Path, form: str, load_path: tuple[str, ...] = ()) -> list[str]:
    """Invoke a trusted Lisp helper in a clean batch Emacs."""
    if not load_path and helper.is_absolute():
        load_path = (str(helper.parent),)
    command = [*BATCH_PREFIX, "--eval", "(setq vc-handled-backends nil)"]
    for directory in load_path:
        command.extend(("-L", directory))
    return [*command, "-l", str(helper), "--eval", form]


def comments_command(form: str) -> list[str]:
    """Evaluate FORM with the library that reads the sections of a Lisp file."""
    return _batch_command(Path("lisp-mnt"), form, (str(Path(__file__).parent),))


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
    return _batch_command(Path(__file__).with_name("qg-elisp-lint.el"), form, load_path)


def list_command(form: str) -> list[str]:
    """Evaluate FORM with the helper that reads the positioned forms of each file."""
    return _batch_command(Path(__file__).with_name("qg-elisp-list.el"), form)


def shims_command() -> list[str]:
    """Report the alias definitions of each file."""
    return _batch_command(Path(__file__).with_name("qg-elisp-shims.el"), "(qg-elisp-shims--main)")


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
    return _batch_command(Path(__file__).with_name("qg-elisp-variant.el"), form)
