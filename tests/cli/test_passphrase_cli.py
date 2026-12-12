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


def test_rename_refuses_passphrase_profile(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    with pytest.raises(ServiceError):
        auth_storage.rename_profile(PROFILE, "renamed")
    assert auth_storage.profile_has_passphrase(PROFILE)


def test_default_profile_root_mirror_removed(fake_credential_store):
    import time

    from notebooklm_tools.core.auth import AuthTokens, save_tokens_to_cache

    tokens = AuthTokens(
        cookies={"SID": "s1"}, csrf_token="c1", session_id="x1", extracted_at=time.time()
    )
    save_tokens_to_cache(tokens, silent=True, profile_name="default")
    root_auth = get_storage_dir() / "auth.json"
    assert root_auth.exists()  # file mode mirrors the default profile
    auth_storage.set_profile_passphrase(PASS1, "default")
    assert not root_auth.exists()
    assert not (get_profile_dir("default") / "cookies.json").exists()


def test_mcp_listing_and_hint_with_a_passphrase_profile(fake_credential_store):
    from notebooklm_tools.mcp.tools.auth import _credential_store_hint
    from notebooklm_tools.services import profiles

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    AuthManager("plain").save_profile(cookies=COOKIES, email="other@example.com")
    new_process()  # the MCP server never registers a provider
    rows = {row["name"]: row for row in profiles.list_profiles()}
    assert rows[PROFILE]["email"] == "me@example.com"
    assert rows["plain"]["email"] == "other@example.com"
    assert profiles.profile_storage_status(PROFILE)["passphrase"] is True
    assert AuthManager("plain").load_profile(force_reload=True).cookies == COOKIES
    with pytest.raises(PassphraseRequiredError) as info:
        AuthManager(PROFILE).load_profile(force_reload=True)
    assert "passphrase" in _credential_store_hint(info.value)
    assert "locked" not in _credential_store_hint(info.value)


def test_cli_interactive_flow_through_the_entry_point(fake_credential_store, monkeypatch):
    """Through the real typer callback: set, change, then a command that decrypts."""
    import notebooklm_tools.cli.passphrase as cli_pp

    answers: list[str] = []
    monkeypatch.setattr(cli_pp, "stdin_is_terminal", lambda: True)
    monkeypatch.setattr(cli_pp.getpass, "getpass", lambda prompt="": answers.pop(0))
    runner = CliRunner()
    make_profile()

    answers[:] = [PASS1, PASS1]
    added = runner.invoke(app, ["auth", "passphrase", "set", "--profile", PROFILE, "--yes"])
    assert added.exit_code == 0, added.output
    assert not answers and auth_storage.profile_has_passphrase(PROFILE)

    new_process()
    answers[:] = [PASS1, "second passphrase", "second passphrase"]  # current, new, repeat
    changed = runner.invoke(app, ["auth", "passphrase", "set", "--profile", PROFILE])
    assert changed.exit_code == 0, changed.output
    assert not answers

    new_process()
    answers[:] = ["second passphrase"]
    to_file = runner.invoke(app, ["auth", "storage", "set", "file", "--profile", PROFILE])
    assert to_file.exit_code == 0, to_file.output
    assert not answers  # asked exactly once
    assert (get_profile_dir(PROFILE) / "cookies.json").exists()
    assert not auth_storage.profile_has_passphrase(PROFILE)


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


def test_file_marker_never_turns_a_passphrase_profile_into_plain_files(fake_credential_store):
    from notebooklm_tools.core.credential_store import PassphrasePolicyError
    from notebooklm_tools.utils.config import set_auth_storage_mode

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    marker = get_profile_dir(PROFILE) / "storage-mode.json"
    marker.unlink()  # a missing marker still means protected
    assert auth_storage.get_storage_status(PROFILE)["mode"] == "protected"

    set_auth_storage_mode(PROFILE, "file")  # an explicit (wrong) marker is refused
    pp.set_passphrase_provider(lambda profile, attempt: PASS1)
    with pytest.raises(PassphrasePolicyError):
        AuthManager(PROFILE).save_profile(cookies=COOKIES)
    assert not (get_profile_dir(PROFILE) / "cookies.json").exists()


def test_ctrl_d_at_the_prompt_never_discards(fake_credential_store, monkeypatch):
    import notebooklm_tools.cli.passphrase as cli_pp

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()

    def eof(prompt=""):
        raise EOFError

    monkeypatch.setattr(cli_pp.getpass, "getpass", eof)
    pp.set_passphrase_provider(cli_pp._ask)
    with pytest.raises(ServiceError):
        auth_storage.resolve_storage_conflict(PROFILE, "file", discard_inaccessible=True)
    assert (get_profile_dir(PROFILE) / "credentials.enc").exists()


def test_typos_never_discard(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    pp.set_passphrase_provider(lambda profile, attempt: "mistyped it")
    with pytest.raises(ServiceError):
        auth_storage.resolve_storage_conflict(PROFILE, "file", discard_inaccessible=True)
    assert (get_profile_dir(PROFILE) / "credentials.enc").exists()
    assert auth_storage.profile_has_passphrase(PROFILE)


def test_set_passphrase_refuses_plain_residue(fake_credential_store):
    make_profile()
    auth_storage.set_storage_mode("protected", PROFILE)
    (get_profile_dir(PROFILE) / "cookies.json").write_text(json.dumps(COOKIES), "utf-8")
    with pytest.raises(ServiceError):
        auth_storage.set_profile_passphrase(PASS1, PROFILE)
    assert not auth_storage.profile_has_passphrase(PROFILE)


def test_prompt_never_holds_the_profile_lock(fake_credential_store):
    import time

    from filelock import FileLock, Timeout

    from notebooklm_tools.core.auth import AuthTokens, save_tokens_to_cache

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    lock_path = get_storage_dir() / "locks" / f"{PROFILE}.lock"
    seen: list[bool] = []

    def provider(profile, attempt):
        other = FileLock(str(lock_path), timeout=0.2)  # another "process"
        try:
            other.acquire()
            other.release()
            seen.append(True)
        except Timeout:
            seen.append(False)
        return PASS1

    pp.set_passphrase_provider(provider)
    tokens = AuthTokens(
        cookies={"SID": "new"}, csrf_token="c", session_id="s", extracted_at=time.time()
    )
    save_tokens_to_cache(tokens, silent=True, profile_name=PROFILE)
    new_process()
    auth_storage.set_storage_mode("file", PROFILE)
    assert seen == [True, True]


def test_login_without_terminal_exits_before_any_browser(fake_credential_store):
    import typer

    from notebooklm_tools.cli.main import _unlock_passphrase_profile_or_exit

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    new_process()
    with pytest.raises(typer.Exit) as info:
        _unlock_passphrase_profile_or_exit(PROFILE)
    assert info.value.exit_code == 3


def test_set_passphrase_removes_browser_before_reencrypting(fake_credential_store, monkeypatch):
    from notebooklm_tools.core.credential_store import CredentialStore

    make_profile()
    auth_storage.set_storage_mode("protected", PROFILE)
    browser = browser_dir()

    def boom(self, profile_name, new_passphrase):
        assert not browser.exists()
        raise RuntimeError("interrupted")

    monkeypatch.setattr(CredentialStore, "set_passphrase", boom)
    with pytest.raises(RuntimeError):
        auth_storage.set_profile_passphrase(PASS1, PROFILE)


def test_unlock_fills_the_unlock_cache_even_after_a_cached_read(fake_credential_store):
    """A warm payload cache must not make unlock() skip the prompt a later save needs."""
    from notebooklm_tools.core.credential_store import CredentialStore

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    calls: list[int] = []
    pp.set_passphrase_provider(lambda profile, attempt: calls.append(1) or PASS1)
    store = CredentialStore()
    store.read_credentials(PROFILE)  # payload cache warm
    pp.forget_unlocked(PROFILE)  # unlock cache cold
    assert store.unlock(PROFILE) is True
    assert calls == [1]
    pp.set_passphrase_provider(None)  # a save must now need no prompt at all
    AuthManager(PROFILE).save_profile(
        cookies=[{"name": "SID", "value": "s2", "domain": ".google.com"}]
    )


def test_discard_never_applies_to_passphrase_profiles(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    pp.set_passphrase_provider(lambda profile, attempt: PASS1)  # even when unlockable
    with pytest.raises(ServiceError):
        auth_storage.resolve_storage_conflict(PROFILE, "file", discard_inaccessible=True)
    assert (get_profile_dir(PROFILE) / "credentials.enc").exists()


def test_missing_marker_reads_as_protected_everywhere(fake_credential_store):
    from notebooklm_tools.utils.config import get_auth_storage_mode

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    (get_profile_dir(PROFILE) / "storage-mode.json").unlink()
    assert get_auth_storage_mode(PROFILE) == "protected"


def test_remove_restores_the_protected_marker(fake_credential_store):
    from notebooklm_tools.utils.config import get_auth_storage_mode

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    (get_profile_dir(PROFILE) / "storage-mode.json").unlink()
    pp.set_passphrase_provider(lambda profile, attempt: PASS1)
    auth_storage.remove_profile_passphrase(PROFILE)
    assert get_auth_storage_mode(PROFILE) == "protected"
    AuthManager(PROFILE).save_profile(cookies=COOKIES)
    assert not (get_profile_dir(PROFILE) / "cookies.json").exists()


def test_failed_change_keeps_the_browser_login(fake_credential_store):
    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    browser = browser_dir()  # signed in again later
    new_process()
    pp.set_passphrase_provider(lambda profile, attempt: "not the passphrase")
    with pytest.raises(ServiceError):
        auth_storage.set_profile_passphrase("a new passphrase", PROFILE)
    assert browser.exists()  # nothing destructive before the current passphrase checks out


def test_login_exit_path_still_removes_browser(fake_credential_store, monkeypatch):
    import typer

    from notebooklm_tools.cli import main as cli_main

    make_profile()
    auth_storage.set_profile_passphrase(PASS1, PROFILE)
    pp.set_passphrase_provider(lambda profile, attempt: PASS1)
    browser = browser_dir()

    def fake_login(*args, **kwargs):
        raise typer.Exit(1)  # an exit path none of the except clauses handle

    monkeypatch.setattr("notebooklm_tools.utils.cdp.extract_cookies_via_cdp", fake_login)
    monkeypatch.setattr(cli_main, "_close_login_chrome", lambda: None)
    result = CliRunner().invoke(app, ["login", "--profile", PROFILE, "--force"])
    assert result.exit_code != 0
    assert not browser.exists()
