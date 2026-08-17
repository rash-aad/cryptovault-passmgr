"""CLI entry point for cryptovault-passmgr."""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from vault.crypto_utils import DecryptionError
from vault.password_gen import generate_password
from vault.store import Vault

DEFAULT_VAULT_PATH = Path("vault.enc")


def _prompt_master_password(confirm: bool = False) -> str:
    pw = getpass.getpass("Master password: ")
    if confirm:
        pw2 = getpass.getpass("Confirm master password: ")
        if pw != pw2:
            print("Passwords did not match.", file=sys.stderr)
            sys.exit(1)
    return pw


def cmd_init(args: argparse.Namespace) -> int:
    path = Path(args.vault)
    master = _prompt_master_password(confirm=True)
    try:
        Vault.init_new(path, master)
    except FileExistsError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(f"Vault created at {path}")
    return 0


def _unlock(args: argparse.Namespace) -> Vault:
    path = Path(args.vault)
    master = _prompt_master_password()
    try:
        return Vault.unlock(path, master)
    except (FileNotFoundError, DecryptionError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)


def cmd_add(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    password = args.password or generate_password()
    vault.add(args.site, args.username, password, notes=args.notes or "")
    print(f"Added entry for '{args.site}'.")
    if not args.password:
        print(f"Generated password: {password}")
    return 0


def cmd_get(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    entry = vault.get(args.site)
    if entry is None:
        print(f"No entry found for '{args.site}'.", file=sys.stderr)
        return 1
    print(f"site:     {args.site}")
    print(f"username: {entry.username}")
    print(f"password: {entry.password}")
    if entry.notes:
        print(f"notes:    {entry.notes}")
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    sites = vault.list_sites()
    if not sites:
        print("Vault is empty.")
    for site in sites:
        print(f"- {site} ({vault.entries[site].username})")
    return 0


def cmd_remove(args: argparse.Namespace) -> int:
    vault = _unlock(args)
    if vault.remove(args.site):
        print(f"Removed entry for '{args.site}'.")
        return 0
    print(f"No entry found for '{args.site}'.", file=sys.stderr)
    return 1


def cmd_generate(args: argparse.Namespace) -> int:
    print(generate_password(length=args.length, use_symbols=not args.no_symbols))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="cryptovault", description="Local encrypted password manager.")
    parser.add_argument("--vault", default=str(DEFAULT_VAULT_PATH), help="Path to the vault file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Create a new vault").set_defaults(func=cmd_init)

    p_add = sub.add_parser("add", help="Add or overwrite an entry")
    p_add.add_argument("site")
    p_add.add_argument("username")
    p_add.add_argument("--password", help="Password to store; omit to auto-generate one")
    p_add.add_argument("--notes", default="")
    p_add.set_defaults(func=cmd_add)

    p_get = sub.add_parser("get", help="Retrieve an entry")
    p_get.add_argument("site")
    p_get.set_defaults(func=cmd_get)

    sub.add_parser("list", help="List all stored sites").set_defaults(func=cmd_list)

    p_remove = sub.add_parser("remove", help="Delete an entry")
    p_remove.add_argument("site")
    p_remove.set_defaults(func=cmd_remove)

    p_gen = sub.add_parser("generate", help="Generate a strong password without storing it")
    p_gen.add_argument("--length", type=int, default=20)
    p_gen.add_argument("--no-symbols", action="store_true")
    p_gen.set_defaults(func=cmd_generate)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
