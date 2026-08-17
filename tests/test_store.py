import pytest

from vault.crypto_utils import DecryptionError
from vault.store import Vault


def test_init_new_creates_empty_vault(tmp_path):
    path = tmp_path / "vault.enc"
    vault = Vault.init_new(path, "master-pw")
    assert path.exists()
    assert vault.list_sites() == []


def test_init_new_refuses_to_overwrite(tmp_path):
    path = tmp_path / "vault.enc"
    Vault.init_new(path, "master-pw")
    with pytest.raises(FileExistsError):
        Vault.init_new(path, "master-pw")


def test_add_get_persists_across_unlock(tmp_path):
    path = tmp_path / "vault.enc"
    vault = Vault.init_new(path, "master-pw")
    vault.add("github.com", "rash-aad", "s3cr3t-pw", notes="personal account")

    reopened = Vault.unlock(path, "master-pw")
    entry = reopened.get("github.com")
    assert entry.username == "rash-aad"
    assert entry.password == "s3cr3t-pw"
    assert entry.notes == "personal account"


def test_unlock_with_wrong_password_raises(tmp_path):
    path = tmp_path / "vault.enc"
    Vault.init_new(path, "master-pw")
    with pytest.raises(DecryptionError):
        Vault.unlock(path, "wrong-pw")


def test_remove_entry(tmp_path):
    path = tmp_path / "vault.enc"
    vault = Vault.init_new(path, "master-pw")
    vault.add("site.com", "user", "pw")
    assert vault.remove("site.com") is True
    assert vault.remove("site.com") is False
    assert vault.list_sites() == []


def test_unlock_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        Vault.unlock(tmp_path / "nope.enc", "pw")
