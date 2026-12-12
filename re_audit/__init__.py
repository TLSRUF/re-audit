"""re-audit: static reverse-engineering-assisted vulnerability triage."""
from importlib.metadata import PackageNotFoundError, version as _version

try:
    # Single source of truth is `version` in pyproject.toml.
    __version__ = _version("re-audit")
except PackageNotFoundError:  # running from a source tree that was never installed
    __version__ = "0+unknown"

__all__ = ["__version__"]
