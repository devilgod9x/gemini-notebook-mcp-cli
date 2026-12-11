"""Fork builds (+devilgod9x.N) check the fork's git tags for updates, never PyPI."""

import json
from unittest.mock import MagicMock, patch

import pytest

from notebooklm_tools.cli import utils as cli_utils
from notebooklm_tools.mcp.tools import server as server_tools
from notebooklm_tools.utils import versioning
from notebooklm_tools.utils.versioning import (
    fetch_latest_fork_version,
    fork_upgrade_commands,
    is_fork_build,
    latest_fork_version,
    version_from_fork_tag,
)

FORK_URL = "git+https://github.com/devilgod9x/gemini-notebook-mcp-cli"


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("0.19.0+devilgod9x.1", True),
        ("1.2.3+devilgod9x.12", True),
        ("0.19.0", False),
        ("0.19.0+local", False),
        ("0.19.0+devilgod9xx.1", False),
        ("not-a-version", False),
    ],
)
def test_is_fork_build(version, expected):
    assert is_fork_build(version) is expected


@pytest.mark.parametrize(
    ("tag", "expected"),
    [
        ("v0.19.0-devilgod9x.1", "0.19.0+devilgod9x.1"),
        ("v1.0.10-devilgod9x.22", "1.0.10+devilgod9x.22"),
        ("v0.19.0", None),
        ("0.19.0-devilgod9x.1", None),
        ("v0.19.0-devilgod9x.1-rc", None),
    ],
)
def test_version_from_fork_tag(tag, expected):
    assert version_from_fork_tag(tag) == expected


def test_latest_fork_version_orders_by_pep440_and_ignores_other_tags():
    tags = [
        "v0.19.0-devilgod9x.2",
        "v0.19.0-devilgod9x.10",
        "v0.18.2",
        "v0.9.0-devilgod9x.99",
        "random",
    ]
    assert latest_fork_version(tags) == "0.19.0+devilgod9x.10"
    assert latest_fork_version(["v0.19.0", "x"]) is None


def test_fetch_latest_fork_version_reads_github_tags():
    body = json.dumps([{"name": "v0.19.0-devilgod9x.1"}, {"name": "v0.20.0-devilgod9x.1"}])
    response = MagicMock()
    response.read.return_value = body.encode()
    response.__enter__.return_value = response
    with patch.object(versioning.urllib.request, "urlopen", return_value=response) as urlopen:
        assert fetch_latest_fork_version() == "0.20.0+devilgod9x.1"
    assert "devilgod9x/gemini-notebook-mcp-cli/tags" in urlopen.call_args[0][0].full_url


def test_fetch_latest_fork_version_returns_none_on_failure():
    with patch.object(versioning.urllib.request, "urlopen", side_effect=OSError("offline")):
        assert fetch_latest_fork_version() is None


def test_fork_upgrade_commands_pin_the_fork_tag():
    uv_cmd, pip_cmd = fork_upgrade_commands("0.20.0+devilgod9x.3")
    assert uv_cmd == f'uv tool install --force "{FORK_URL}@v0.20.0-devilgod9x.3"'
    assert pip_cmd == f'pip install --upgrade "{FORK_URL}@v0.20.0-devilgod9x.3"'


def test_cli_fork_build_never_queries_pypi(monkeypatch):
    monkeypatch.setattr(cli_utils, "__version__", "0.19.0+devilgod9x.1")
    monkeypatch.setattr(cli_utils, "_get_cached_version_info", lambda: None)
    monkeypatch.setattr(cli_utils, "_save_version_cache", lambda v: None)
    monkeypatch.setattr(
        cli_utils, "fetch_latest_fork_version", lambda timeout=2: "0.19.0+devilgod9x.2"
    )
    with patch.object(cli_utils.urllib.request, "urlopen") as urlopen:
        assert cli_utils.check_for_updates() == (True, "0.19.0+devilgod9x.2")
    urlopen.assert_not_called()


def test_cli_ignores_cached_pypi_result_for_fork_build(monkeypatch, tmp_path):
    cache = tmp_path / "update_check.json"
    cache.write_text(json.dumps({"latest_version": "0.20.0", "checked_at": 9e18}))
    monkeypatch.setattr(cli_utils, "__version__", "0.19.0+devilgod9x.1")
    monkeypatch.setattr(cli_utils, "_get_cache_path", lambda: cache)
    monkeypatch.setattr(cli_utils.time, "time", lambda: 9e18)
    assert cli_utils._get_cached_version_info() is None


def test_server_info_fork_build_offers_fork_tag(monkeypatch):
    monkeypatch.setattr(server_tools, "__version__", "0.19.0+devilgod9x.1")
    monkeypatch.setattr(
        server_tools, "fetch_latest_fork_version", lambda timeout=2: "0.19.0+devilgod9x.2"
    )
    monkeypatch.setattr(server_tools, "_version_cache", None)
    monkeypatch.setattr(server_tools, "_check_auth_status", lambda: "configured")
    monkeypatch.setattr(server_tools, "_check_storage_warning", lambda: None)
    monkeypatch.setattr(server_tools, "_profile_summary", lambda: {})

    with (
        patch.object(server_tools.urllib.request, "urlopen") as urlopen,
        patch(
            "notebooklm_tools.mcp.tools.server._runtime_capabilities",
            return_value={"schema_version": 1},
        ),
    ):
        result = server_tools.server_info()

    urlopen.assert_not_called()
    assert result["latest_version"] == "0.19.0+devilgod9x.2"
    assert result["update_available"] is True
    assert result["update_command"] == (
        f'uv tool install --force "{FORK_URL}@v0.19.0-devilgod9x.2"'
    )
    assert "notebooklm-mcp-cli" not in result["pip_update_command"]


def _fake_response(names, link=None):
    response = MagicMock()
    response.read.return_value = json.dumps([{"name": n} for n in names]).encode()
    response.headers = {"Link": link} if link else {}
    response.__enter__.return_value = response
    return response


def test_fetch_latest_fork_version_follows_pagination():
    page2 = "https://api.github.com/repositories/1/tags?per_page=100&page=2"
    responses = [
        _fake_response(["v0.15.0", "v0.19.0-devilgod9x.1"], link=f'<{page2}>; rel="next"'),
        _fake_response(["v0.19.0-devilgod9x.3"]),
    ]
    with patch.object(versioning.urllib.request, "urlopen", side_effect=responses) as urlopen:
        assert fetch_latest_fork_version() == "0.19.0+devilgod9x.3"
    assert urlopen.call_count == 2
    assert urlopen.call_args_list[1][0][0].full_url == page2


def test_fetch_latest_fork_version_ignores_next_links_off_github_api():
    responses = [
        _fake_response(["v0.19.0-devilgod9x.1"], link='<https://evil.example/x>; rel="next"')
    ]
    with patch.object(versioning.urllib.request, "urlopen", side_effect=responses) as urlopen:
        assert fetch_latest_fork_version() == "0.19.0+devilgod9x.1"
    assert urlopen.call_count == 1


def test_fetch_latest_fork_version_stops_after_max_pages():
    nxt = "https://api.github.com/repositories/1/tags?page=9"
    responses = [
        _fake_response([f"v0.19.0-devilgod9x.{i}"], link=f'<{nxt}>; rel="next"')
        for i in range(1, 20)
    ]
    with patch.object(versioning.urllib.request, "urlopen", side_effect=responses) as urlopen:
        assert fetch_latest_fork_version() == (
            f"0.19.0+devilgod9x.{versioning.FORK_TAGS_MAX_PAGES}"
        )
    assert urlopen.call_count == versioning.FORK_TAGS_MAX_PAGES


def test_cli_caches_failed_check(monkeypatch, tmp_path):
    cache = tmp_path / "update_check.json"
    monkeypatch.setattr(cli_utils, "__version__", "0.19.0+devilgod9x.1")
    monkeypatch.setattr(cli_utils, "_get_cache_path", lambda: cache)
    calls = []
    monkeypatch.setattr(
        cli_utils, "fetch_latest_fork_version", lambda timeout=2: calls.append(1) or None
    )
    assert cli_utils.check_for_updates() == (False, None)
    assert cli_utils.check_for_updates() == (False, None)
    assert len(calls) == 1  # second call served from the failure cache

    data = json.loads(cache.read_text())
    data["checked_at"] -= cli_utils._FAILED_CHECK_TTL_SECONDS + 1
    cache.write_text(json.dumps(data))
    cli_utils.check_for_updates()
    assert len(calls) == 2  # failure cache expired


def test_version_flag_reports_failed_check(monkeypatch):
    from typer.testing import CliRunner

    from notebooklm_tools.cli.main import app

    monkeypatch.setattr(cli_utils, "check_for_updates", lambda: (False, None))
    result = CliRunner().invoke(app, ["--version"])
    assert "Could not check for updates" in result.output
    assert "latest version" not in result.output


def test_server_info_never_suggests_an_older_tag(monkeypatch):
    monkeypatch.setattr(server_tools, "__version__", "0.19.0+devilgod9x.3")
    monkeypatch.setattr(server_tools, "_get_latest_pypi_version", lambda: "0.19.0+devilgod9x.2")
    monkeypatch.setattr(server_tools, "_check_auth_status", lambda: "configured")
    monkeypatch.setattr(server_tools, "_check_storage_warning", lambda: None)
    monkeypatch.setattr(server_tools, "_profile_summary", lambda: {})
    with patch(
        "notebooklm_tools.mcp.tools.server._runtime_capabilities",
        return_value={"schema_version": 1},
    ):
        result = server_tools.server_info()
    assert result["update_available"] is False
    assert result["update_command"].endswith('@v0.19.0-devilgod9x.3"')


def test_current_version_is_a_fork_build():
    from notebooklm_tools import __version__

    assert is_fork_build(__version__), "fork releases must keep the +devilgod9x.N suffix"


def test_docs_pin_the_current_fork_tag():
    """Every fork tag pinned in the install docs must match the current version."""
    import re
    import subprocess
    from pathlib import Path

    from notebooklm_tools import __version__
    from notebooklm_tools.utils.versioning import fork_release_tag

    root = Path(__file__).resolve().parents[1]
    expected = fork_release_tag(__version__)
    pattern = re.compile(r"v\d+\.\d+\.\d+-devilgod9x\.\d+")
    try:
        tracked = subprocess.run(
            ["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True
        ).stdout.split()
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git not available")
    stale = []
    for rel in tracked:
        if rel == "CHANGELOG.md" or rel.startswith("tests/"):
            continue
        if not (rel.endswith(".md") or rel == "desktop-extension/manifest.json"):
            continue
        text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        stale += [f"{rel}: {tag}" for tag in set(pattern.findall(text)) if tag != expected]
    assert not stale, f"docs pin an old fork tag (expected {expected}): {stale}"
