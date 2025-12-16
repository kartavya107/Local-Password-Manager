from __future__ import annotations

import json
import os
from getpass import getpass
from typing import Optional

from db import DBConfig, connect, ensure_meta_row, fetch_meta, add_item, list_services, search_items, get_item, update_item, delete_item
from crypto import derive_key, encrypt_password, decrypt_password, make_verifier, verify_master_password
from password_tools import generate_password, estimate_entropy

CONFIG_FILE = "config.json"


def load_config() -> Optional[dict]:
    if os.path.exists(CONFIG_FILE):
        with open(CONFIG_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return None


def save_config(cfg: dict) -> None:
    with open(CONFIG_FILE, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=2)


def prompt_db_config() -> DBConfig:
    print("\nMySQL connection setup (local is recommended).")
    host = input("Host [localhost]: ").strip() or "localhost"
    port_raw = input("Port [3306]: ").strip() or "3306"
    user = input("User [root]: ").strip() or "root"
    password = getpass("MySQL password (input hidden): ")
    database = input("Database [password_manager]: ").strip() or "password_manager"

    try:
        port = int(port_raw)
    except ValueError:
        port = 3306

    cfg = {"host": host, "port": port, "user": user, "database": database}
    save_config(cfg)
    return DBConfig(host=host, port=port, user=user, password=password, database=database)


def get_db_config() -> DBConfig:
    cfg = load_config()
    if cfg:
        print("Loaded MySQL config from config.json")
        password = getpass("MySQL password (input hidden): ")
        return DBConfig(
            host=cfg.get("host", "localhost"),
            port=int(cfg.get("port", 3306)),
            user=cfg.get("user", "root"),
            password=password,
            database=cfg.get("database", "password_manager"),
        )
    return prompt_db_config()


def setup_or_unlock(conn) -> bytes:
    """
    Ensures vault_meta exists. Returns derived key bytes after master password is verified.
    """
    meta = fetch_meta(conn)

    if meta is None:
        print("\nVault not initialized yet.")
        print("Create a MASTER PASSWORD (you will need it every time).")
        while True:
            mp1 = getpass("Set master password: ")
            mp2 = getpass("Confirm master password: ")
            if mp1 != mp2:
                print("Passwords don't match. Try again.\n")
                continue
            if len(mp1) < 8:
                print("Use at least 8 characters for the master password.\n")
                continue
            break

        salt = os.urandom(16)
        key = derive_key(mp1, salt)
        v_nonce, v_ct = make_verifier(key)
        ensure_meta_row(conn, salt, v_nonce, v_ct)
        print("Vault initialized.\n")
        return key

    salt, v_nonce, v_ct = meta
    for _ in range(3):
        mp = getpass("Enter master password to unlock: ")
        key = derive_key(mp, salt)
        if verify_master_password(key, v_nonce, v_ct):
            print("Unlocked.\n")
            return key
        print("Wrong master password.\n")

    raise SystemExit("Too many failed attempts. Exiting.")


def menu() -> str:
    print("=== Local Password Manager ===")
    print("1) Add credential")
    print("2) List services")
    print("3) Search (service/login)")
    print("4) View credential by ID")
    print("5) Update credential by ID")
    print("6) Delete credential by ID")
    print("7) Generate password")
    print("8) Check password strength")
    print("0) Exit")
    return input("Choose: ").strip()


def add_flow(conn, key: bytes):
    service = input("Service (e.g., Google, Valorant): ").strip()
    login = input("Login (username/email): ").strip()
    password = getpass("Password to store (hidden): ")
    url = input("URL (optional): ").strip() or None
    notes = input("Notes (optional): ").strip() or None

    nonce, ct = encrypt_password(key, password)
    add_item(conn, service, login, nonce, ct, url, notes)
    print("Saved.\n")


def list_flow(conn):
    services = list_services(conn)
    if not services:
        print("No saved services yet.\n")
        return
    print("\nServices:")
    for s in services:
        print(f"- {s}")
    print("")


def search_flow(conn):
    term = input("Search term: ").strip()
    rows = search_items(conn, term)
    if not rows:
        print("No matches.\n")
        return
    print("\nMatches:")
    for r in rows:
        print(f"ID {r['id']} | {r['service']} | {r['login']} | updated {r['updated_at']}")
    print("")


def view_flow(conn, key: bytes):
    try:
        item_id = int(input("ID: ").strip())
    except ValueError:
        print("Invalid ID.\n")
        return
    row = get_item(conn, item_id)
    if not row:
        print("Not found.\n")
        return
    pw = decrypt_password(key, row["nonce"], row["ciphertext"])
    print("\n--- Credential ---")
    print(f"ID: {row['id']}")
    print(f"Service: {row['service']}")
    print(f"Login: {row['login']}")
    print(f"Password: {pw}")
    print(f"URL: {row.get('url') or ''}")
    print(f"Notes: {row.get('notes') or ''}")
    print(f"Created: {row['created_at']}")
    print(f"Updated: {row['updated_at']}")
    print("")


def update_flow(conn, key: bytes):
    try:
        item_id = int(input("ID to update: ").strip())
    except ValueError:
        print("Invalid ID.\n")
        return

    row = get_item(conn, item_id)
    if not row:
        print("Not found.\n")
        return

    print("Press Enter to keep existing value.")
    service = input(f"Service [{row['service']}]: ").strip() or row["service"]
    login = input(f"Login [{row['login']}]: ").strip() or row["login"]
    url = input(f"URL [{row.get('url') or ''}]: ").strip() or row.get("url")
    notes = input(f"Notes [{(row.get('notes') or '')[:30]}...]: ").strip() or row.get("notes")

    change_pw = input("Change password? (y/N): ").strip().lower() == "y"
    if change_pw:
        password = getpass("New password (hidden): ")
    else:
        # keep old encrypted password
        password = decrypt_password(key, row["nonce"], row["ciphertext"])

    nonce, ct = encrypt_password(key, password)
    update_item(conn, item_id, service, login, nonce, ct, url, notes)
    print("Updated.\n")


def delete_flow(conn):
    try:
        item_id = int(input("ID to delete: ").strip())
    except ValueError:
        print("Invalid ID.\n")
        return
    sure = input("Type DELETE to confirm: ").strip()
    if sure != "DELETE":
        print("Cancelled.\n")
        return
    delete_item(conn, item_id)
    print("Deleted.\n")


def gen_flow():
    try:
        length = int(input("Length [16]: ").strip() or "16")
    except ValueError:
        length = 16
    use_symbols = (input("Include symbols? (Y/n): ").strip().lower() != "n")
    pw = generate_password(length=length, use_symbols=use_symbols)
    print(f"\nGenerated password:\n{pw}\n")


def strength_flow():
    pw = getpass("Password to check (hidden): ")
    res = estimate_entropy(pw)
    print(f"\nLength: {res.length}")
    print(f"Estimated charset size: {res.approx_charset_size}")
    print(f"Estimated entropy: {res.entropy_bits:.1f} bits")
    print(f"Rating: {res.rating}\n")


def main():
    cfg = get_db_config()
    conn = connect(cfg)

    try:
        key = setup_or_unlock(conn)
        while True:
            choice = menu()
            if choice == "1":
                add_flow(conn, key)
            elif choice == "2":
                list_flow(conn)
            elif choice == "3":
                search_flow(conn)
            elif choice == "4":
                view_flow(conn, key)
            elif choice == "5":
                update_flow(conn, key)
            elif choice == "6":
                delete_flow(conn)
            elif choice == "7":
                gen_flow()
            elif choice == "8":
                strength_flow()
            elif choice == "0":
                print("Bye.")
                break
            else:
                print("Invalid choice.\n")
    finally:
        conn.close()


if __name__ == "__main__":
    main()
