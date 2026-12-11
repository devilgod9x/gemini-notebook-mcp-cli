"""Shared package-version comparison helpers."""

from packaging.version import InvalidVersion, Version


def is_newer_version(current: str, latest: str) -> bool:
    """Return whether latest is newer than current under PEP 440."""
    try:
        return Version(latest) > Version(current)
    except InvalidVersion:
        return False


# This fork is not published to PyPI. A PyPI pin such as
# "notebooklm-mcp-cli==<version>" would install upstream's package (or fail for
# a fork-only version like "0.19.0+devilgod9x.1"), so uvx launchers pin the
# fork's own git tag instead.
FORK_REPO_URL = "https://github.com/devilgod9x/gemini-notebook-mcp-cli"


def fork_release_tag(version: str) -> str:
    """Return the git tag for a fork version: "0.19.0+devilgod9x.1" -> "v0.19.0-devilgod9x.1".

    "+" is replaced so the tag is safe inside a URL.
    """
    return "v" + version.replace("+", "-")


def pinned_uvx_source(version: str) -> str:
    """Return the `uvx --from` source that runs exactly this fork version."""
    return f"git+{FORK_REPO_URL}@{fork_release_tag(version)}"
