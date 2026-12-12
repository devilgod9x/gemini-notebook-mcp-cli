"""Passphrase profiles through AuthManager, services and the CLI (experimental feature)."""

import json

import pytest
from typer.testing import CliRunner

from notebooklm_tools.cli.main import app
from notebooklm_tools.core import credential_passphrase as pp
from notebooklm_tools.core.auth import AuthManager
from notebooklm_tools.core.credential_store import (
    PassphraseRequiredError,
    clear_credential_cache,
)
from notebooklm_tools.services import auth_storage
from notebooklm_tools.services.errors import ServiceError, ValidationError
from notebooklm_tools.utils.config import get_profile_dir, get_storage_dir

PROFILE = "work"
PASS1 = "correct horse battery"
COOKIES = [{"name": "SID", "value": "s1", "domain": ".google.com"}]


@pytest.fixture(autouse=True)
def _fresh(monkeypatch):
    monkeypatch.setattr(pp, "DEFAULT_SCRYPT_N", 2**15)
    pp.set_passphrase_provider(None)
    pp.forget_unlocked()
    clear_credential_cache()
    yield
    pp.set_passphrase_provider(None)
    pp.forget_unlocked()
    clear_credential_cache()


def new_process():
    pp.forget_unlocked()
    clear_credential_cache()


def make_profile(email="me@example.com"):
    AuthManager(PROFILE).save_profile(cookies=COOKIES, csrf_token="c1", email=email)


def browser_dir():
    path = get_storage_dir() / "chrome-profiles" / PROFILE
    path.mkdir(parents=True, exist_ok=True)
    (path / "Cookies").write_text("x", encoding="utf-8")
    return path


def enc_text():
    return (get_profile_dir(PROFILE) / "credentials.enc").read_text(encoding="utf-8")


def test_set_passphrase_on_plain_profile_protects_and_forgets_browser(fake_credential_store):
    make_profile()
    browser = browser_dir()
    result = auth_storage.set_profile_passphrase(PASS1, PROFILE)
    assert result["action"] == "added"
    assert str(browser) in result["removed_browser_dirs"]
    assert not browser.exists()
    status = auth_storage.get_storage_status(PROFILE)
    assert status["mode"] == "protected" and status["passphrase"] is True
    assert not (get_profile_dir(PROFILE) / "cookies.json").exists()
    assert auth_storage.profile_has_passphrase(PROFILE)

    result = auth_storage.set_profile_passphrase("a different passphrase", PROFILE)
    assert result["action"] == "changed"


def test_set_passphrase_refuses_while_browser_open(fake_credential_store):
    make_profile()
    browser = browser_dir()
    (browser / "SingletonLock").write_text("", encoding="utf-8")
    with pytest.raises(ServiceError):
        auth_storage.set_profile_passphrase(PASS1, PROFILE)
    assert not auth_storage.profile_has_passphrase(PROFILE)


def test_short_passphrase_is_validation_error(fake_credential_store):
    make_profile()
    with pytest.raises(ValidationError):
        auth_storage.set_profile_passphrase("short", PROFILE)


def test_save_profile_while_locked_writes_nothing(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    before = enc_text()
    new_process()
    with pytest.raises(PassphraseRequiredError):
        AuthManager(PROFILE).save_profile(
            cookies=[{"name": "SID", "value": "new", "domain": ".google.com"}]
        )
    assert enc_text() == before


def test_save_profile_with_passphrase_keeps_v2(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    pp.set_passphrase_provider(lambda profile, attempt: PASS1)
    new_cookies = [{"name": "SID", "value": "new", "domain": ".google.com"}]
    AuthManager(PROFILE).save_profile(cookies=new_cookies)
    assert json.loads(enc_text())["version"] == 2
    loaded = AuthManager(PROFILE).load_profile(force_reload=True)
    assert loaded.cookies == new_cookies
    assert loaded.revision == json.loads(enc_text())["revision"]


def test_remove_passphrase_service(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    auth_storage.remove_profile_passphrase(PROFILE)
    assert not auth_storage.profile_has_passphrase(PROFILE)
    new_process()
    assert AuthManager(PROFILE).load_profile(force_reload=True).cookies == COOKIES
    with pytest.raises(ServiceError):
        auth_storage.remove_profile_passphrase(PROFILE)


def test_discard_inaccessible_refuses_when_passphrase_not_entered(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    with pytest.raises(ServiceError):
        auth_storage.resolve_storage_conflict(PROFILE, "file", discard_inaccessible=True)
    assert (get_profile_dir(PROFILE) / "credentials.enc").exists()


def test_headless_refresh_skipped_for_passphrase_profile(fake_credential_store, monkeypatch):
    from notebooklm_tools.core.exceptions import AuthenticationError
    from notebooklm_tools.utils import auth_browser

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)

    def no_browser(*args, **kwargs):
        raise AssertionError("a browser backend was selected")

    monkeypatch.setattr(auth_browser, "select_auth_backend", no_browser)
    assert auth_browser.run_headless_auth(profile_name=PROFILE) is None
    with pytest.raises(AuthenticationError):
        auth_browser.run_headless_auth(profile_name=PROFILE, raise_on_error=True)


def test_login_cleanup_removes_browser_only_for_passphrase_profiles(fake_credential_store):
    from notebooklm_tools.cli.main import _forget_browser_if_passphrase

    make_profile()
    browser = browser_dir()
    _forget_browser_if_passphrase(PROFILE)
    assert browser.exists()  # no passphrase: keep the browser login

    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    browser = browser_dir()  # a new sign-in recreated it
    _forget_browser_if_passphrase(PROFILE)
    assert not browser.exists()


def test_cli_passphrase_set_needs_terminal():
    result = CliRunner().invoke(app, ["auth", "passphrase", "set", "--profile", PROFILE])
    assert result.exit_code == 3
    assert "interactive terminal" in result.output


def test_cli_locked_profile_exits_3(fake_credential_store):
    from notebooklm_tools.cli.utils import get_client

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    import typer

    with pytest.raises(typer.Exit) as info:
        get_client(PROFILE)
    assert info.value.exit_code == 3


def test_cli_profile_list_and_status_do_not_decrypt(fake_credential_store, monkeypatch):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    runner = CliRunner()
    monkeypatch.setenv("COLUMNS", "200")
    listed = runner.invoke(app, ["login", "profile", "list"])
    assert listed.exit_code == 0, listed.output
    assert "me@example.com" in listed.output and "(passphrase)" in listed.output
    status = runner.invoke(app, ["auth", "storage", "status", "--profile", PROFILE])
    assert status.exit_code == 0, status.output
    assert "Passphrase:" in status.output
