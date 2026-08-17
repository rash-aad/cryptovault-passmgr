"""Encrypted-at-rest JSON vault: {salt, nonce, ciphertext} envelope on disk."""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from vault.crypto_utils import decrypt, derive_key, encrypt, generate_salt


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


@dataclass
class Entry:
    username: str
    password: str
    notes: str = ""


@dataclass
class Vault:
    path: Path
    key: bytes
    salt: bytes
    entries: dict[str, Entry] = field(default_factory=dict)

    @classmethod
    def init_new(cls, path: Path, master_password: str) -> "Vault":
        if path.exists():
            raise FileExistsError(f"Vault already exists at {path}; refusing to overwrite.")
        salt = generate_salt()
        key = derive_key(master_password, salt)
        vault = cls(path=path, key=key, salt=salt, entries={})
        vault.save()
        return vault

    @classmethod
    def unlock(cls, path: Path, master_password: str) -> "Vault":
        if not path.exists():
            raise FileNotFoundError(f"No vault found at {path}. Run 'init' first.")
        with open(path, encoding="utf-8") as f:
            envelope = json.load(f)

        salt = _unb64(envelope["salt"])
        nonce = _unb64(envelope["nonce"])
        ciphertext = _unb64(envelope["ciphertext"])
        key = derive_key(master_password, salt)

        plaintext = decrypt(nonce, ciphertext, key)  # raises DecryptionError on wrong password
        raw_entries = json.loads(plaintext.decode("utf-8"))
        entries = {name: Entry(**data) for name, data in raw_entries.items()}
        return cls(path=path, key=key, salt=salt, entries=entries)

    def save(self) -> None:
        plaintext = json.dumps({name: e.__dict__ for name, e in self.entries.items()}).encode("utf-8")
        nonce, ciphertext = encrypt(plaintext, self.key)
        envelope = {
            "salt": _b64(self.salt),
            "nonce": _b64(nonce),
            "ciphertext": _b64(ciphertext),
        }
        tmp_path = self.path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            json.dump(envelope, f, indent=2)
        os.replace(tmp_path, self.path)  # atomic write: no partial/corrupt vault on crash

    def add(self, site: str, username: str, password: str, notes: str = "") -> None:
        self.entries[site] = Entry(username=username, password=password, notes=notes)
        self.save()

    def get(self, site: str) -> Entry | None:
        return self.entries.get(site)

    def remove(self, site: str) -> bool:
        if site in self.entries:
            del self.entries[site]
            self.save()
            return True
        return False

    def list_sites(self) -> list[str]:
        return sorted(self.entries)
