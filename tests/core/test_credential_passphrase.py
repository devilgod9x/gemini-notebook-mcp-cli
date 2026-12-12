"""Optional passphrase on top of Protected mode (credentials.enc envelope v2)."""

import base64
import json

import pytest

from notebooklm_tools.core import credential_passphrase as pp
from notebooklm_tools.core.credential_store import (
    PENDING_ENVELOPE_NAME,
    CorruptCiphertextError,
    CredentialStore,
    PassphraseError,
    PassphrasePolicyError,
    PassphraseRequiredError,
    WrongPassphraseError,
    clear_credential_cache,
    get_envelope_revision,
    get_installation_identity,
    is_passphrase_protected,
)
from notebooklm_tools.utils.config import get_profile_dir, get_storage_dir

PROFILE = "work"
PAYLOAD = {"cookies": {"SID": "s1", "HSID": "h1"}, "csrf_token": "c1", "session_id": "x1"}
PASS1 = "correct horse battery"
PASS2 = "another long secret"


@pytest.fixture(autouse=True)
def _fresh_passphrase_state(monkeypatch):
    # Cheapest allowed work factor keeps the suite fast.
    monkeypatch.setattr(pp, "DEFAULT_SCRYPT_N", 2**15)
    pp.set_passphrase_provider(None)
    pp.forget_unlocked()
    clear_credential_cache()
    yield
    pp.set_passphrase_provider(None)
    pp.forget_unlocked()
    clear_credential_cache()


class Asker:
    """A passphrase provider that records how often it was asked."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self, profile_name, attempt):
        self.calls += 1
        return self.answers[min(self.calls, len(self.answers)) - 1]


def new_process():
    """Forget everything a process keeps in memory, as a new nlm run would."""
    pp.forget_unlocked()
    clear_credential_cache()


def enc_path(profile=PROFILE):
    return get_profile_dir(profile) / "credentials.enc"


def envelope(profile=PROFILE):
    return json.loads(enc_path(profile).read_text(encoding="utf-8"))


def write_envelope(env, profile=PROFILE):
    enc_path(profile).write_text(json.dumps(env), encoding="utf-8")


def keystore_value(backend, profile=PROFILE):
    identity = get_installation_identity(get_storage_dir())
    return backend.get_password(
        "notebooklm-mcp-cli.credentials.v1", f"{identity.installation_id}:{profile}"
    )


def protected_with_passphrase(passphrase=PASS1):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    store.set_passphrase(PROFILE, passphrase)
    return store


def test_round_trip_asks_once_per_process(fake_credential_store):
    store = protected_with_passphrase()
    env = envelope()
    assert env["version"] == 2
    assert set(env) == {"version", "revision", "key_id", "kdf", "nonce", "ciphertext"}
    assert env["kdf"]["name"] == "scrypt" and env["kdf"]["n"] == 2**15
    assert keystore_value(fake_credential_store).startswith(f"nlmpp1:{env['key_id']}:")
    assert is_passphrase_protected(PROFILE)
    assert get_envelope_revision(enc_path()) == env["revision"]

    new_process()
    asker = Asker(PASS1)
    pp.set_passphrase_provider(asker)
    assert store.read_credentials(PROFILE) == PAYLOAD
    new_payload = dict(PAYLOAD, csrf_token="c2")
    store.write_credentials(PROFILE, new_payload)
    clear_credential_cache()
    assert store.read_credentials(PROFILE) == new_payload
    assert asker.calls == 1

    # Ordinary saves keep the salt and the key; only revision and nonce change.
    after = envelope()
    assert after["kdf"] == env["kdf"] and after["key_id"] == env["key_id"]
    assert after["revision"] != env["revision"]


def test_read_with_revision_is_one_snapshot(fake_credential_store):
    store = protected_with_passphrase()
    payload, revision = store.read_credentials_with_revision(PROFILE)
    assert payload == PAYLOAD
    assert revision == envelope()["revision"]


def test_without_provider_fails_fast(fake_credential_store):
    store = protected_with_passphrase()
    new_process()
    with pytest.raises(PassphraseRequiredError):
        store.read_credentials(PROFILE)


def test_cancelled_prompt_is_required_error(fake_credential_store):
    store = protected_with_passphrase()
    new_process()
    pp.set_passphrase_provider(lambda profile, attempt: None)
    with pytest.raises(PassphraseRequiredError):
        store.read_credentials(PROFILE)


def test_wrong_passphrase_is_not_corrupt_and_retries(fake_credential_store):
    store = protected_with_passphrase()
    new_process()
    asker = Asker("wrong one 1", "wrong one 2", "wrong one 3")
    pp.set_passphrase_provider(asker)
    with pytest.raises(WrongPassphraseError) as info:
        store.read_credentials(PROFILE)
    assert not isinstance(info.value, CorruptCiphertextError)
    assert asker.calls == pp.MAX_UNLOCK_ATTEMPTS
    # Wording must not look like a locked keystore (resolve --discard-inaccessible).
    text = str(info.value).lower()
    assert "locked" not in text and "unavailable" not in text and "timed out" not in text


def test_second_try_succeeds(fake_credential_store):
    store = protected_with_passphrase()
    new_process()
    asker = Asker("not the passphrase", PASS1)
    pp.set_passphrase_provider(asker)
    assert store.read_credentials(PROFILE) == PAYLOAD
    assert asker.calls == 2


def test_nfkc_normalized(fake_credential_store):
    store = protected_with_passphrase("password１２３")  # fullwidth digits
    new_process()
    pp.set_passphrase_provider(Asker("password123"))
    assert store.read_credentials(PROFILE) == PAYLOAD


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e["kdf"].__setitem__("salt", base64.b64encode(b"\x01" * 16).decode()),
        lambda e: e["kdf"].__setitem__("n", 2**16),
        lambda e: e.__setitem__("revision", "0" * 32),
        lambda e: e.__setitem__("nonce", base64.b64encode(b"\x02" * 12).decode()),
    ],
)
def test_tampered_header_fails(fake_credential_store, mutate):
    store = protected_with_passphrase()
    env = envelope()
    mutate(env)
    write_envelope(env)
    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    with pytest.raises(PassphraseError):
        store.read_credentials(PROFILE)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e.__setitem__("key_id", "0123456789abcdef"),
        lambda e: e.__setitem__("version", 1),
        lambda e: e.pop("kdf"),
        lambda e: e.__setitem__("extra", 1),
    ],
)
def test_structural_tampering_is_policy_error(fake_credential_store, mutate):
    store = protected_with_passphrase()
    env = envelope()
    mutate(env)
    write_envelope(env)
    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    with pytest.raises(PassphrasePolicyError):
        store.read_credentials(PROFILE)


@pytest.mark.parametrize(
    "kdf_change",
    [{"n": 2**30}, {"n": 2**14}, {"r": 1024}, {"p": 16}, {"n": True}, {"name": "argon2id"}],
)
def test_unsafe_kdf_parameters_rejected_before_derivation(
    fake_credential_store, monkeypatch, kdf_change
):
    store = protected_with_passphrase()
    env = envelope()
    env["kdf"].update(kdf_change)
    write_envelope(env)
    new_process()
    pp.set_passphrase_provider(Asker(PASS1))

    def must_not_run(*args, **kwargs):
        raise AssertionError("scrypt ran on an unvalidated header")

    monkeypatch.setattr(pp, "stretch_passphrase", must_not_run)
    with pytest.raises(PassphrasePolicyError):
        store.read_credentials(PROFILE)


def test_old_v1_file_copied_back_is_refused(fake_credential_store):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    old_v1 = enc_path().read_text(encoding="utf-8")
    old_key = keystore_value(fake_credential_store)
    store.set_passphrase(PROFILE, PASS1)
    assert keystore_value(fake_credential_store) != old_key  # the v1 key is gone

    enc_path().write_text(old_v1, encoding="utf-8")
    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    with pytest.raises(PassphrasePolicyError):
        store.read_credentials(PROFILE)
    # and a save must not "repair" it into an unprotected file
    with pytest.raises(PassphrasePolicyError):
        store.write_credentials(PROFILE, PAYLOAD)
    assert enc_path().read_text(encoding="utf-8") == old_v1


def test_missing_file_with_passphrase_key_fails_closed(fake_credential_store):
    store = protected_with_passphrase()
    enc_path().unlink()
    with pytest.raises(PassphrasePolicyError):
        store.write_credentials(PROFILE, PAYLOAD)
    assert not enc_path().exists()
    assert keystore_value(fake_credential_store).startswith("nlmpp1:")


def test_stale_writer_after_change_cannot_write(fake_credential_store):
    store = protected_with_passphrase(PASS1)
    stale_memory = dict(pp._UNLOCKED)  # what a long-running process unlocked earlier
    store.set_passphrase(PROFILE, PASS2)
    after_change = enc_path().read_text(encoding="utf-8")

    new_process()
    pp._UNLOCKED.update(stale_memory)
    with pytest.raises(PassphraseRequiredError):
        store.write_credentials(PROFILE, dict(PAYLOAD, csrf_token="stale"))
    pp.set_passphrase_provider(Asker(PASS1, PASS1, PASS1))
    with pytest.raises(WrongPassphraseError):
        store.write_credentials(PROFILE, dict(PAYLOAD, csrf_token="stale"))
    assert enc_path().read_text(encoding="utf-8") == after_change

    new_process()
    pp.set_passphrase_provider(Asker(PASS2))
    assert store.read_credentials(PROFILE) == PAYLOAD


def test_locked_write_leaves_no_marker(fake_credential_store):
    store = protected_with_passphrase()
    before = enc_path().read_text(encoding="utf-8")
    new_process()
    with pytest.raises(PassphraseRequiredError):
        store.write_credentials(PROFILE, dict(PAYLOAD, csrf_token="new"))
    assert enc_path().read_text(encoding="utf-8") == before
    assert not (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()


def test_remove_passphrase_rotates_key_and_reads_without_prompt(fake_credential_store):
    store = protected_with_passphrase()
    pass_key = keystore_value(fake_credential_store)
    store.set_passphrase(PROFILE, None)
    assert envelope()["version"] == 1
    value = keystore_value(fake_credential_store)
    assert not value.startswith("nlmpp1:") and value not in pass_key
    new_process()
    assert store.read_credentials(PROFILE) == PAYLOAD
    assert not is_passphrase_protected(PROFILE)


def test_change_requires_current_passphrase(fake_credential_store):
    store = protected_with_passphrase(PASS1)
    new_process()
    with pytest.raises(PassphraseRequiredError):
        store.set_passphrase(PROFILE, PASS2)
    assert envelope()["version"] == 2
    pp.set_passphrase_provider(Asker(PASS1))
    store.set_passphrase(PROFILE, PASS2)
    new_process()
    pp.set_passphrase_provider(Asker(PASS2))
    assert store.read_credentials(PROFILE) == PAYLOAD


def test_short_passphrase_rejected(fake_credential_store):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    with pytest.raises(ValueError):
        store.set_passphrase(PROFILE, "short")
    assert envelope()["version"] == 1


def test_crash_after_key_replaced_is_finished_by_next_read(fake_credential_store, monkeypatch):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    _crash_after_key_write(store, monkeypatch)
    assert (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()

    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    assert CredentialStore().read_credentials(PROFILE) == PAYLOAD
    assert envelope()["version"] == 2
    assert not (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()
    assert not (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()


def test_crash_before_key_replaced_rolls_back(fake_credential_store, monkeypatch):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)

    def crash(service, account, password):
        raise RuntimeError("simulated crash before the keystore write")

    # monkeypatch.context(): undo() would also undo the storage isolation fixtures.
    with monkeypatch.context() as m:
        m.setattr(store._worker, "set_password", crash)
        m.setattr(CredentialStore, "_recover_pending_rekey", lambda *args: None)
        with pytest.raises(RuntimeError):
            store.set_passphrase(PROFILE, PASS1)

    new_process()
    assert CredentialStore().read_credentials(PROFILE) == PAYLOAD  # no prompt: still v1
    assert envelope()["version"] == 1
    assert not (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()


def test_delete_removes_key_and_pending(fake_credential_store):
    store = protected_with_passphrase()
    (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).write_text("{}", encoding="utf-8")
    store.delete_credentials(PROFILE)
    assert keystore_value(fake_credential_store) is None
    assert not enc_path().exists()
    assert not (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()
    assert not any(k[2] == PROFILE for k in pp._UNLOCKED)


def test_older_versions_cannot_use_a_passphrase_key():
    """Older nlm releases decode the keystore value as plain base64 and must fail."""
    value = pp.format_keystore_value(b"k" * 32, pp.new_key_id())
    try:
        decoded = base64.b64decode(value)
    except Exception:
        return
    assert len(decoded) != 32


def test_keystore_value_round_trip():
    key_id = pp.new_key_id()
    parsed = pp.parse_keystore_value(pp.format_keystore_value(b"k" * 32, key_id))
    assert parsed.raw == b"k" * 32 and parsed.key_id == key_id
    plain = pp.parse_keystore_value(pp.format_keystore_value(b"k" * 32, None))
    assert plain.key_id is None and not plain.requires_passphrase
    with pytest.raises(CorruptCiphertextError):
        pp.parse_keystore_value("nlmpp1:XYZ:" + base64.b64encode(b"k" * 32).decode())


def _crash_after_key_write(store, monkeypatch):
    """A process killed right after the keystore write (no in-process cleanup runs)."""
    real_set = store._worker.set_password

    def set_then_crash(service, account, password):
        real_set(service, account, password)
        raise RuntimeError("simulated crash after the keystore write")

    with monkeypatch.context() as m:
        m.setattr(store._worker, "set_password", set_then_crash)
        m.setattr(CredentialStore, "_recover_pending_rekey", lambda *args: None)
        with pytest.raises(RuntimeError):
            store.set_passphrase(PROFILE, PASS1)


def test_transient_pending_read_error_keeps_both_files(fake_credential_store, monkeypatch):
    from pathlib import Path

    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    _crash_after_key_write(store, monkeypatch)
    pending = get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME
    real_read = Path.read_bytes

    def flaky(self):
        if self.name == PENDING_ENVELOPE_NAME:
            raise OSError("sharing violation")
        return real_read(self)

    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    with monkeypatch.context() as m:
        m.setattr(Path, "read_bytes", flaky)
        with pytest.raises(OSError):
            CredentialStore().read_credentials(PROFILE)
    assert pending.exists() and enc_path().exists()
    assert CredentialStore().read_credentials(PROFILE) == PAYLOAD  # recovered afterwards
    assert not pending.exists()


def test_damaged_pending_never_replaces_a_matching_live_file(fake_credential_store):
    from notebooklm_tools.core.credential_store import CredentialStoreError

    store = protected_with_passphrase()
    good = enc_path().read_text(encoding="utf-8")
    env = envelope()
    env["ciphertext"] = base64.b64encode(b"garbage" * 4).decode()
    (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).write_text(json.dumps(env), "utf-8")
    new_process()
    with pytest.raises(CredentialStoreError):  # ambiguous: keep both, decide nothing
        store.read_credentials(PROFILE)
    assert enc_path().read_text(encoding="utf-8") == good


def test_neither_file_matching_keeps_both(fake_credential_store):
    from notebooklm_tools.core.credential_store import CredentialStoreError

    store = protected_with_passphrase()
    env = envelope()
    env["key_id"] = "0123456789abcdef"
    write_envelope(env)
    pending = get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME
    pending.write_text(json.dumps(env), "utf-8")
    new_process()
    with pytest.raises(CredentialStoreError):
        store.read_credentials(PROFILE)
    assert pending.exists() and enc_path().exists()


def test_oversized_envelope_is_refused_before_the_key_rotates(fake_credential_store, monkeypatch):
    from notebooklm_tools.core import credential_store as cs
    from notebooklm_tools.core.credential_store import OversizedCiphertextError

    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    old_key = keystore_value(fake_credential_store)
    size = len(enc_path().read_bytes())
    monkeypatch.setattr(cs, "MAX_ENVELOPE_SIZE", size + 20)  # v1 fits, v2 header does not
    with pytest.raises(OversizedCiphertextError):
        store.set_passphrase(PROFILE, PASS1)
    assert keystore_value(fake_credential_store) == old_key
    assert envelope()["version"] == 1


def test_startup_reconcile_finishes_an_interrupted_rekey(fake_credential_store, monkeypatch):
    from notebooklm_tools.core.auth_migration import reconcile_pending_operations

    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    _crash_after_key_write(store, monkeypatch)
    assert (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()
    reconcile_pending_operations(PROFILE)
    assert envelope()["version"] == 2
    assert not (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()
    assert not (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()


def test_marker_left_without_pending_is_cleared(fake_credential_store):
    store = protected_with_passphrase()
    store._write_operation_marker(PROFILE, operation="rekey", phase="key_committed")
    new_process()
    pp.set_passphrase_provider(Asker(PASS1))
    assert store.read_credentials(PROFILE) == PAYLOAD
    assert not (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()


@pytest.mark.parametrize(
    "mutate",
    [
        lambda e: e.__setitem__("nonce", base64.b64encode(b"abc").decode()),
        lambda e: e.__setitem__("nonce", "not base64 !!"),
        lambda e: e.__setitem__("ciphertext", base64.b64encode(b"short").decode()),
        lambda e: e.__setitem__("ciphertext", 12345),
    ],
)
def test_malformed_v2_fields_are_corrupt_not_wrong_passphrase(fake_credential_store, mutate):
    store = protected_with_passphrase()
    env = envelope()
    mutate(env)
    write_envelope(env)
    new_process()
    asker = Asker(PASS1)
    pp.set_passphrase_provider(asker)
    with pytest.raises(CorruptCiphertextError):
        store.read_credentials(PROFILE)
    assert asker.calls == 0  # corruption is reported before any prompt


def test_pending_v2_counts_as_passphrase_protected(fake_credential_store, monkeypatch):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)
    _crash_after_key_write(store, monkeypatch)
    assert envelope()["version"] == 1  # live file not replaced yet
    assert is_passphrase_protected(PROFILE)


def test_unknown_keystore_format_is_a_policy_error():
    with pytest.raises(PassphrasePolicyError):
        pp.parse_keystore_value("nlmpp2:0123456789abcdef:" + base64.b64encode(b"k" * 32).decode())
    with pytest.raises(PassphrasePolicyError):
        pp.parse_key_id("0123456789abcdef\n")


def test_failed_keystore_write_cleans_up_at_once(fake_credential_store, monkeypatch):
    store = CredentialStore()
    store.write_credentials(PROFILE, PAYLOAD)

    def refuse(service, account, password):
        raise RuntimeError("keychain prompt denied")

    with monkeypatch.context() as m:
        m.setattr(store._worker, "set_password", refuse)
        with pytest.raises(RuntimeError):
            store.set_passphrase(PROFILE, PASS1)
    assert not (get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME).exists()
    assert not (get_storage_dir() / "operations" / f"{PROFILE}.json").exists()
    assert not is_passphrase_protected(PROFILE)
    assert envelope()["version"] == 1


def test_valid_pending_is_kept_when_both_claim_the_key(fake_credential_store):
    from notebooklm_tools.core.credential_store import CredentialStoreError

    store = protected_with_passphrase()
    good = enc_path().read_text(encoding="utf-8")
    env = envelope()
    env["ciphertext"] = base64.b64encode(b"x" * 40).decode()  # live damaged, same key_id
    write_envelope(env)
    pending = get_profile_dir(PROFILE) / PENDING_ENVELOPE_NAME
    pending.write_text(good, encoding="utf-8")
    new_process()
    with pytest.raises(CredentialStoreError):
        store.read_credentials(PROFILE)
    assert pending.read_text(encoding="utf-8") == good  # the intact copy survives


def test_prompt_under_a_held_lock_fails_instead_of_blocking(fake_credential_store):
    from notebooklm_tools.core.credential_store import get_profile_lock

    store = protected_with_passphrase()
    new_process()
    asker = Asker(PASS1)
    pp.set_passphrase_provider(asker)
    with get_profile_lock(PROFILE), pytest.raises(PassphraseRequiredError):
        store.write_credentials(PROFILE, PAYLOAD)
    assert asker.calls == 0
