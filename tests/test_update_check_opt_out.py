"""NOTEBOOKLM_DISABLE_UPDATE_CHECK=1 stops every update check from touching the network."""

from unittest.mock import patch

import pytest

from notebooklm_tools.cli import utils as cli_utils
from notebooklm_tools.mcp.tools import server as server_tools
from notebooklm_tools.utils import versioning
from notebooklm_tools.utils.versioning import UPDATE_CHECK_DISABLE_ENV, update_check_disabled


@pytest.mark.parametrize(
    ("value", "expected"), [("1", True), ("0", False), ("", False), ("true", False)]
)
def test_flag_parsing(monkeypatch, value, expected):
    monkeypatch.setenv(UPDATE_CHECK_DISABLE_ENV, value)
    assert update_check_disabled() is expected


def test_flag_unset_means_enabled(monkeypatch):
    monkeypatch.delenv(UPDATE_CHECK_DISABLE_ENV, raising=False)
    assert update_check_disabled() is False


@pytest.fixture
def disabled(monkeypatch):
    monkeypatch.setenv(UPDATE_CHECK_DISABLE_ENV, "1")


@pytest.mark.parametrize("version", ["0.19.0+devilgod9x.2", "0.19.0"])
def test_cli_check_makes_no_request_and_touches_no_cache(disabled, monkeypatch, tmp_path, version):
    cache = tmp_path / "update_check.json"
    monkeypatch.setattr(cli_utils, "__version__", version)
    monkeypatch.setattr(cli_utils, "_get_cache_path", lambda: cache)
    with (
        patch.object(cli_utils.urllib.request, "urlopen") as cli_urlopen,
        patch.object(versioning.urllib.request, "urlopen") as fork_urlopen,
    ):
        assert cli_utils.check_for_updates() == (False, None)
    cli_urlopen.assert_not_called()
    fork_urlopen.assert_not_called()
    assert not cache.exists()


def test_fork_fetch_is_a_no_op(disabled):
    with patch.object(versioning.urllib.request, "urlopen") as urlopen:
        assert versioning.fetch_latest_fork_version() is None
    urlopen.assert_not_called()


def test_version_flag_says_disabled(disabled, monkeypatch):
    from typer.testing import CliRunner

    from notebooklm_tools.cli.main import app

    called = []
    monkeypatch.setattr(cli_utils, "check_for_updates", lambda: called.append(1) or (False, None))
    result = CliRunner().invoke(app, ["--version"])
    assert "Update check disabled" in result.output
    assert not called


def _server_info(monkeypatch):
    monkeypatch.setattr(server_tools, "_version_cache", None)
    monkeypatch.setattr(server_tools, "_check_auth_status", lambda: "configured")
    monkeypatch.setattr(server_tools, "_check_storage_warning", lambda: None)
    monkeypatch.setattr(server_tools, "_profile_summary", lambda: {})
    with patch(
        "notebooklm_tools.mcp.tools.server._runtime_capabilities",
        return_value={"schema_version": 1},
    ):
        return server_tools.server_info()


def test_server_info_disabled_makes_no_request(disabled, monkeypatch):
    with (
        patch.object(server_tools.urllib.request, "urlopen") as pypi_urlopen,
        patch.object(versioning.urllib.request, "urlopen") as fork_urlopen,
    ):
        result = _server_info(monkeypatch)
    pypi_urlopen.assert_not_called()
    fork_urlopen.assert_not_called()
    assert result["update_check"] == "disabled"
    assert result["latest_version"] is None
    assert result["update_available"] is False


def test_server_info_reports_enabled_by_default(monkeypatch):
    monkeypatch.delenv(UPDATE_CHECK_DISABLE_ENV, raising=False)
    monkeypatch.setattr(server_tools, "_get_latest_pypi_version", lambda: None)
    assert _server_info(monkeypatch)["update_check"] == "enabled"
