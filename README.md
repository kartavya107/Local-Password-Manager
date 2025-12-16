# Local Password Manager (Python + MySQL)

This project is a **local, offline-first password manager** built with **Python** and **MySQL**.

It lets you store credentials like:

- *Where it’s used*: `service` (e.g., HackTheBox, Valorant, Google, Microsoft)
- *Login*: username / email
- *Secret*: password (**encrypted before it ever touches the database**)
- Optional: URL + notes

The focus of this project is to demonstrate:
- clean CRUD design,
- database-backed storage,
- practical cryptography fundamentals (key derivation + authenticated encryption),
- and a usable CLI workflow.

---

## What this app does

### Credential management (CRUD)
- **Add** a new credential (service + login + password)
- **List** all saved credentials (shows metadata, not plaintext passwords)
- **Search** by service or login (partial match)
- **View** a single credential by ID (decrypts password only when requested)
- **Update** an existing credential by ID
- **Delete** a credential by ID

### Password utilities
- **Password generator** (length + character set options)
- **Password strength estimate** (entropy-based)

### Security model (high level)
- You set a **master password** the first time you run the app.
- The master password is **never stored**.
- A key is derived from the master password using **PBKDF2-HMAC-SHA256**.
- Passwords are encrypted using **AES-256-GCM** (authenticated encryption).
- If you forget the master password, **stored passwords cannot be recovered** (by design).

---

## How encryption & unlocking works (detailed)

This app uses the `cryptography` library and follows a standard pattern:

1. **Generate a random salt** (16 bytes) on first run.
2. Derive an encryption key from the master password:
   - KDF: PBKDF2-HMAC-SHA256
   - Iterations: **250,000** (`PBKDF2_ITERS` in `crypto.py`)
   - Output key length: **32 bytes** (AES-256)
3. Store only a *verifier* in the database:
   - The app encrypts a fixed internal string (`VERIFIER_TEXT`) using AES-GCM.
   - On subsequent runs, it re-derives the key and tries to decrypt the verifier.
   - If decryption succeeds and matches the expected text, the master password is correct.

**What’s stored in MySQL:**
- `vault_meta.salt` → random salt used for PBKDF2
- `vault_meta.verifier_nonce` + `vault_meta.verifier_ct` → used only to verify the master password
- For each credential:
  - `vault_items.nonce` (12 bytes)
  - `vault_items.ciphertext` (AES-GCM output; includes authentication tag)

**What is NOT stored:**
- Master password
- Plaintext passwords

> AES-GCM provides confidentiality and integrity (tamper detection). If ciphertext is modified, decryption fails.

---

## Project layout

```
local_password_manager/
  main.py            # CLI entrypoint + user flows
  db.py              # MySQL connection + CRUD queries
  crypto.py          # PBKDF2 key derivation + AES-GCM encrypt/decrypt + verifier
  password_tools.py  # generator + entropy strength estimator
  schema.sql         # database + tables
  requirements.txt   # Python dependencies
  README.md          # this file
```

---

## Database schema (explained)

### 1) `vault_meta` (one row only)
Stores everything needed to validate the master password and derive keys safely.

| Column | Type | Meaning |
|---|---|---|
| `id` | `TINYINT PK` | Always `1` (single-row table) |
| `salt` | `BINARY(16)` | Random PBKDF2 salt |
| `verifier_nonce` | `BINARY(12)` | AES-GCM nonce for the verifier |
| `verifier_ct` | `VARBINARY(128)` | Encrypted verifier blob |
| `created_at` | timestamp | Creation time |

### 2) `vault_items` (one row per credential)

| Column | Type | Meaning |
|---|---|---|
| `id` | `INT PK` | Auto-increment credential ID |
| `service` | `VARCHAR(100)` | e.g., Google, HackTheBox |
| `login` | `VARCHAR(120)` | username/email |
| `nonce` | `BINARY(12)` | AES-GCM nonce for this password |
| `ciphertext` | `VARBINARY(2048)` | Encrypted password (GCM ciphertext+tag) |
| `url` | `VARCHAR(255)` | Optional |
| `notes` | `TEXT` | Optional |
| `created_at`, `updated_at` | timestamp | Metadata |

A uniqueness constraint prevents duplicates:
- `UNIQUE (service, login)`

---

## Setup

### 1) Requirements
- Python **3.10+**
- MySQL Server (local)
- Pip

Install Python deps:
```bash
pip install -r requirements.txt
```

### 2) Create the database + tables
Open MySQL and run:

```sql
SOURCE schema.sql;
```

This creates:
- database: `password_manager`
- tables: `vault_meta`, `vault_items`

> If you prefer, you can copy/paste the contents of `schema.sql` into your MySQL client.

---

## Running the app

From the project folder:
```bash
python main.py
```

### First run
1. The app asks for your MySQL connection (host/user/password).
2. It detects there is no `vault_meta` row yet.
3. It prompts you to **create a master password**.
4. It stores `salt + encrypted verifier` in `vault_meta`.
5. You can now add credentials.

### Subsequent runs
1. The app reads `vault_meta` to load the salt + verifier.
2. It prompts for the master password.
3. If the verifier decrypts correctly, the vault unlocks and you can decrypt passwords.

---

## CLI menu (what each option does)

1. **Add credential**
   - Prompts for service, login, password (hidden), optional URL/notes
   - Encrypts password and inserts into `vault_items`

2. **List services**
   - Shows stored entries (ID, service, login, and timestamps)
   - Does **not** reveal passwords

3. **Search (service/login)**
   - Partial match search across `service` and `login`

4. **View credential by ID**
   - Fetches one record by `id`
   - Decrypts and prints the password only for that record

5. **Update credential by ID**
   - You can change service/login/password/url/notes
   - If password is changed, it is re-encrypted with a fresh nonce

6. **Delete credential by ID**
   - Removes the record permanently

7. **Generate password**
   - Creates a random password using `secrets` under the hood

8. **Check password strength**
   - Estimates strength based on entropy
   - Helpful for comparing candidate passwords

0. **Exit**

---

## Configuration & where credentials live

### MySQL connection
On first run, the app can save your DB connection info locally in:
- `config.json`

This is purely for convenience so you don’t retype host/user every time.

**Security tip:** treat `config.json` as sensitive (it may include DB username).
If you don’t want it stored, you can delete the file and re-enter details each run.

### Where encrypted passwords are stored
Encrypted data is stored in MySQL:
- `password_manager.vault_items`

The app only decrypts a password when you choose **View credential by ID**.

---

## Security notes / limitations (important)

- **If you forget the master password, you cannot recover passwords.**
  - There is no backdoor and no “reset” that can decrypt old entries.
- This is a learning project. It is not a replacement for a battle-tested password manager.
- Keep your MySQL server local and locked down.
- Consider full-disk encryption on your machine if you want extra protection.
- Backups:
  - If you back up your database, you are backing up encrypted passwords (good),
  - but you still need the master password to decrypt them.

---

## Troubleshooting

### “Access denied for user …”
- Verify MySQL username/password
- Ensure the user has permissions to `password_manager` database

### “Unknown database 'password_manager'”
- Run `schema.sql` again (the DB must exist)

### “Invalid master password”
- You entered the wrong master password
- If forgotten, the only way forward is:
  1) delete `vault_meta` and `vault_items` (or drop the DB),
  2) recreate schema,
  3) start fresh with a new master password.

---

## Ideas to extend this project (nice upgrades)
- Clipboard copy with auto-clear timer (careful with security)
- Auto-lock after inactivity
- Import/export (CSV for metadata, encrypted export for secrets)
- Tagging & favorites
- GUI (Tkinter) or a local web UI (Flask)
- Use Argon2 (instead of PBKDF2) for key derivation
- Per-item “associated data” binding (e.g., bind ciphertext to service+login)

---

## License
Use freely for learning and coursework.
