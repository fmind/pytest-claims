"""Enable pytest's built-in pytester fixture for plugin integration tests."""

from __future__ import annotations

pytest_plugins = ["pytester"]
collect_ignore = ["fixtures"]
