"""Shared package-version comparison helpers."""

import json
import os
import re
import time
import urllib.request

from packaging.version import InvalidVersion, Version

UPDATE_CHECK_DISABLE_ENV = "NOTEBOOKLM_DISABLE_UPDATE_CHECK"


def update_check_disabled() -> bool:
    """Return True when NOTEBOOKLM_DISABLE_UPDATE_CHECK=1 turns off update checks.

    When set, nothing contacts PyPI or GitHub to look for a newer version
    (CLI notice, ``nlm --version`` and the MCP ``server_info`` tool).
    """
    return os.environ.get(UPDATE_CHECK_DISABLE_ENV) == "1"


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


# Fork releases are "<upstream base>+devilgod9x.<n>" and tagged
# "v<upstream base>-devilgod9x.<n>". They are not on PyPI, so update checks
# for a fork build read the fork's git tags instead: comparing against PyPI
# would offer upstream's package, which replaces the fork.
FORK_LOCAL_PREFIX = "devilgod9x"
FORK_TAGS_API_URL = (
    "https://api.github.com/repos/devilgod9x/gemini-notebook-mcp-cli/tags?per_page=100"
)
_FORK_TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)-devilgod9x\.(\d+)$")


def is_fork_build(version: str) -> bool:
    """Return whether a version string is one of this fork's releases."""
    try:
        local = Version(version).local
    except InvalidVersion:
        return False
    return bool(local) and local.split(".")[0] == FORK_LOCAL_PREFIX


def version_from_fork_tag(tag: str) -> str | None:
    """Map "v0.19.0-devilgod9x.1" to "0.19.0+devilgod9x.1"; None for other tags."""
    match = _FORK_TAG_RE.match(tag)
    if not match:
        return None
    return f"{match.group(1)}+{FORK_LOCAL_PREFIX}.{match.group(2)}"


def latest_fork_version(tag_names: list[str]) -> str | None:
    """Return the newest fork version among git tag names, or None."""
    versions = [v for v in (version_from_fork_tag(t) for t in tag_names) if v]
    if not versions:
        return None
    return max(versions, key=Version)


FORK_TAGS_MAX_PAGES = 5
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def _next_page_url(link_header: str | None) -> str | None:
    """Return the rel="next" URL from a GitHub Link header, if it stays on api.github.com."""
    if not link_header:
        return None
    match = _LINK_NEXT_RE.search(link_header)
    if not match or not match.group(1).startswith("https://api.github.com/"):
        return None
    return match.group(1)


def fetch_latest_fork_version(timeout: float = 2) -> str | None:
    """Return the newest fork release from the fork's GitHub tags, or None on any failure.

    Follows GitHub's pagination (at most ``FORK_TAGS_MAX_PAGES`` pages) so a newer
    tag is not missed once the repository has more than 100 tags. ``timeout`` is
    the budget for the whole lookup, not per page.
    """
    if update_check_disabled():
        return None
    deadline = time.monotonic() + timeout
    url: str | None = FORK_TAGS_API_URL
    names: list[str] = []
    for _ in range(FORK_TAGS_MAX_PAGES):
        if url is None:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            req = urllib.request.Request(
                url,
                headers={
                    "User-Agent": "notebooklm-mcp-cli",
                    "Accept": "application/vnd.github+json",
                },
            )
            with urllib.request.urlopen(req, timeout=remaining) as response:
                data = json.loads(response.read().decode())
                link = response.headers.get("Link") if response.headers else None
        except Exception:
            return None
        if not isinstance(data, list):
            return None
        names.extend(
            t["name"] for t in data if isinstance(t, dict) and isinstance(t.get("name"), str)
        )
        url = _next_page_url(link if isinstance(link, str) else None)
    return latest_fork_version(names)


def fork_upgrade_commands(version: str) -> tuple[str, str]:
    """Return (uv, pip) commands that install the given fork release."""
    source = pinned_uvx_source(version)
    return (
        f'uv tool install --force "{source}"',
        f'pip install --upgrade "{source}"',
    )
