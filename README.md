# cryptovault-passmgr

A local, encrypted-at-rest password manager built to demonstrate applied
cryptography: authenticated encryption, memory-hard key derivation, and safe
secret-handling practices.

## Features

- **scrypt** key derivation from your master password (memory-hard, tunable
  cost parameters — resistant to GPU/ASIC brute-force, unlike a plain hash).
- **AES-256-GCM** authenticated encryption for the vault contents — any
  tampering with the encrypted file is detected on unlock (`InvalidTag`)
  instead of silently returning corrupted data.
- **Unique random nonce per write** — GCM's one hard rule (never reuse a
  nonce under the same key) is enforced by construction.
- **Atomic writes** (`os.replace`) — a crash mid-save can't leave you with a
  half-written, corrupted vault file.
- Master password is entered via `getpass` (hidden input, never a CLI arg —
  so it never lands in shell history or `ps`).
- Built-in cryptographically secure password generator (`secrets` module).

## Installation

```bash
git clone https://github.com/rash-aad/cryptovault-passmgr.git
cd cryptovault-passmgr
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
# Create a new vault (prompts for + confirms a master password)
python -m vault.cli init

# Add an entry (auto-generates a strong password if --password is omitted)
python -m vault.cli add github.com rash-aad

# Retrieve an entry
python -m vault.cli get github.com

# List all sites stored in the vault
python -m vault.cli list

# Remove an entry
python -m vault.cli remove github.com

# Generate a strong password without storing it
python -m vault.cli generate --length 24
```

Every command except `generate` prompts for the master password via hidden
input and unlocks `vault.enc` (override the path with `--vault <path>`).

## On-disk format

The vault file is a JSON envelope: `{salt, nonce, ciphertext}`, all
base64-encoded. The salt is per-vault and persists across saves; a fresh
nonce is generated on every write. The plaintext (a JSON map of
`site -> {username, password, notes}`) never touches disk.

## Testing

```bash
python -m pytest tests/ -v
```

19 tests cover key derivation determinism, encrypt/decrypt round-trips,
tamper detection, wrong-password rejection, vault persistence across
lock/unlock cycles, and the password generator's entropy/character-class
guarantees.

## Tech stack

Python 3.12 · [`cryptography`](https://cryptography.io/) (scrypt, AES-GCM) ·
`secrets` · `pytest`

## Threat model / limitations

This is a portfolio/learning project, not an audited production secrets
manager. It protects against someone reading the vault file at rest without
the master password; it does **not** protect against a compromised host
(keyloggers, memory scraping) or a weak master password. For production use,
prefer an audited tool (1Password, Bitwarden, KeePassXC).
