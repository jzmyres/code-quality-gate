"""Repository fixtures for runs judged by the candidate tree's own declared inputs."""
from __future__ import annotations

import json

from support import FixtureCase

__all__ = ()


def with_inputs(config: str, *paths: str) -> str:
    values = ", ".join(json.dumps(path) for path in paths)
    return config.replace(
        "[code]",
        f'[inputs]\npaths = [{values}]\n\n[code]',
    )


class InputsCase(FixtureCase):
    def commit_revision(self) -> str:
        self.commit_all()
        return self.git("rev-parse", "HEAD").stdout.strip()
