import pytest
from cryptography.fernet import Fernet, InvalidToken

import simorgh.storage as storage
from simorgh.storage import (
    AccountLimitError, AccountStore, Settings, UsernameTakenError,
    WeakPasswordError, WrongPasswordError, WrongRecoveryKeyError, read_backup,
)

PW = "correct horse battery"
ENTRY = {"issuer": "GitHub", "account": "me", "secret": "JBSWY3DPEHPK3PXP",
         "digits": 6, "period": 30, "algorithm": "SHA1"}


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    monkeypatch.setitem(storage.SCRYPT, "n", 2**10)  # keep tests quick


@pytest.fixture
def store(tmp_path):
    return AccountStore(tmp_path)


def test_create_unlock_roundtrip(store):
    acc, _ = store.create("Danial", PW)
    acc.add(ENTRY)
    again = store.list()[0]
    assert again.username == "Danial"
    again.unlock(PW)
    assert again.entries[0]["issuer"] == "GitHub"
    assert "id" in again.entries[0]
    assert oct(again.path.stat().st_mode & 0o777) == "0o600"


def test_wrong_password(store):
    store.create("a", PW)
    with pytest.raises(WrongPasswordError):
        store.list()[0].unlock("wrong password!!")


def test_weak_password(store):
    with pytest.raises(WeakPasswordError):
        store.create("a", "short")


def test_account_limit(store):
    for i in range(4):
        store.create(f"user{i}", PW)
    with pytest.raises(AccountLimitError):
        store.create("user5", PW)


def test_duplicate_username(store):
    store.create("Bob", PW)
    with pytest.raises(UsernameTakenError):
        store.create("bob", PW)


def test_change_password(store):
    acc, old_recovery = store.create("a", PW)
    acc.add(ENTRY)
    new_recovery = acc.change_password(PW, "new password 123")
    assert new_recovery != old_recovery
    with pytest.raises(WrongRecoveryKeyError):
        store.list()[0].reset_with_recovery(old_recovery, "another password!")
    fresh = store.list()[0]
    with pytest.raises(WrongPasswordError):
        fresh.unlock(PW)
    fresh.unlock("new password 123")
    assert len(fresh.entries) == 1


def test_recovery(store):
    acc, recovery = store.create("a", PW)
    acc.add(ENTRY)
    fresh = store.list()[0]
    new_recovery = fresh.reset_with_recovery(
        recovery.lower().replace("-", " "), "another password!")
    assert new_recovery != recovery
    assert len(fresh.entries) == 1
    store.list()[0].unlock("another password!")
    with pytest.raises(WrongRecoveryKeyError):  # old key is dead now
        store.list()[0].reset_with_recovery(recovery, "third password!!")


def test_backup_and_restore(store, tmp_path):
    acc, _ = store.create("a", PW)
    acc.add(ENTRY)
    backup = tmp_path / "b.simorgh-backup"
    acc.export_backup(backup, "backup password!")
    with pytest.raises(WrongPasswordError):
        read_backup(backup, "wrong")
    data = read_backup(backup, "backup password!")
    assert data["username"] == "a"
    restored, _ = AccountStore(tmp_path / "other").create(
        "a", PW, entries=data["entries"])
    assert restored.entries[0]["issuer"] == "GitHub"


def test_merge_skips_duplicates(store):
    acc, _ = store.create("a", PW)
    acc.add(ENTRY)
    assert acc.merge_entries([ENTRY, {**ENTRY, "issuer": "GitLab"}]) == 1
    assert len(acc.entries) == 2


def test_remove_entry(store):
    acc, _ = store.create("a", PW)
    entry = acc.add(ENTRY)
    acc.remove(entry["id"])
    assert acc.entries == []


def test_delete_account(store):
    acc, _ = store.create("a", PW)
    with pytest.raises(WrongPasswordError):
        acc.delete("nope nope nope")
    acc.delete(PW)
    assert store.list() == []

def test_regenerate_recovery(store):
    acc, old = store.create("a", PW)
    with pytest.raises(WrongPasswordError):
        acc.regenerate_recovery("wrong password!!")
    new = acc.regenerate_recovery(PW)
    assert new != old
    fresh = store.list()[0]
    with pytest.raises(WrongRecoveryKeyError):
        fresh.reset_with_recovery(old, "another password!")
    fresh.reset_with_recovery(new, "another password!")


def test_settings(tmp_path):
    s = Settings(tmp_path)
    assert s.get("auto_lock") == 300
    s.set("auto_lock", 60)
    assert Settings(tmp_path).get("auto_lock") == 60


@pytest.mark.parametrize("operation", ["password", "reset", "recovery"])
def test_rotation_reencrypts_vault(store, operation):
    account, recovery_key = store.create("a", PW)
    entry = account.add(ENTRY)
    raw_before = account._read()
    previous_data_key = storage._unwrap(raw_before["pw"], PW, raw_before["kdf"])

    password = PW
    if operation == "password":
        password = "replacement password"
        recovery_key = account.change_password(PW, password)
    elif operation == "reset":
        password = "replacement password"
        recovery_key = account.reset_with_recovery(recovery_key, password)
    else:
        recovery_key = account.regenerate_recovery(PW)

    raw_after = account._read()
    with pytest.raises(InvalidToken):
        Fernet(previous_data_key).decrypt(raw_after["data"].encode("ascii"))

    fresh = store.list()[0]
    fresh.unlock(password)
    assert fresh.entries == [entry]
    fresh.reset_with_recovery(recovery_key, "another replacement password")
    assert fresh.entries == [entry]


def test_restore_validates_entries_before_returning_them(store, tmp_path):
    account, _ = store.create("a", PW)
    account.add(ENTRY)
    del account.entries[0]["account"]
    backup = tmp_path / "invalid.simorgh-backup"
    account.export_backup(backup, "backup password!")
    with pytest.raises(ValueError, match="Invalid account"):
        read_backup(backup, "backup password!")


def test_backup_size_limit_applies_to_export_and_restore(store, tmp_path, monkeypatch):
    account, _ = store.create("a", PW)
    backup = tmp_path / "large.simorgh-backup"
    account.export_backup(backup, "backup password!")
    original = backup.read_bytes()
    monkeypatch.setattr(storage, "MAX_BACKUP_BYTES", len(original) - 1)
    with pytest.raises(ValueError, match="too large"):
        read_backup(backup, "backup password!")
    with pytest.raises(ValueError, match="too large"):
        account.export_backup(backup, "backup password!")
    assert backup.read_bytes() == original
