"""Encrypted storage for the secrets kept in navi.db: the Tenable API keys, the
Resend API key, the SMTP password, and the SSH service-account password and key file path.

The access and secret keys are encrypted with AES-256-GCM before they are written
to the ``keys`` table, and decrypted only when navi needs them for a request. The
encryption key never lives in navi.db, so a copied, shared or backed-up database
does not expose working API credentials.

Stored format: ``enc:v2:`` + urlsafe-base64(12-byte nonce || ciphertext || 16-byte tag).
Each value is bound to its column name as associated data, so an access key and a
secret key cannot be swapped without the decryption failing.

Where the master key comes from, in order:
  1. NAVI_ENCRYPTION_KEY - urlsafe-base64 of 32 random bytes. Generate one with
     ``python -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"``.
     Use this for Docker / CI where the home directory is not persistent.
  2. NAVI_KEY_FILE       - path to a file holding that key.
  3. ~/.navi/navi.key    - created automatically (mode 0600) on first use.

The AES-256 key is derived from the master key with HKDF-SHA256. Key files written
by earlier navi versions (Fernet keys, also 32 random bytes in urlsafe base64) work
unchanged.

Older rows are still read: plaintext rows, and ``enc:v1:`` rows written with Fernet
(AES-128) by the previous version. Both are re-encrypted with AES-256-GCM in place
the first time they are loaded.
"""
import base64
import binascii
import os
import stat

import click
from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .database import new_db_connection

ENC_PREFIX = "enc:v2:"          # AES-256-GCM (current)
LEGACY_FERNET_PREFIX = "enc:v1:"  # Fernet / AES-128 (read and migrate only)
NONCE_SIZE = 12
HKDF_INFO = b"navi api keys aes-256-gcm v2"
DEFAULT_KEY_FILE = os.path.join(os.path.expanduser("~"), ".navi", "navi.key")
DATABASE = r"navi.db"


_warned = False


def warn_once(err):
    """Print a decryption problem once per process (every plugin connects at import)."""
    global _warned
    if not _warned:
        click.echo("\n{}\nRe-enter your keys with 'navi config keys'.\n".format(err))
        _warned = True


class KeyDecryptionError(Exception):
    """Stored API keys exist but cannot be decrypted with the available key."""


def _key_file_path():
    return os.environ.get("NAVI_KEY_FILE") or DEFAULT_KEY_FILE


def _generate_master_key():
    return base64.urlsafe_b64encode(os.urandom(32))


# Set only while rotate_master_key() re-encrypts under the new key.
_override_master_key = None


def _load_or_create_master_key(create=True):
    if _override_master_key is not None:
        return _override_master_key
    env_key = os.environ.get("NAVI_ENCRYPTION_KEY")
    if env_key:
        return env_key.strip().encode()

    path = _key_file_path()
    if os.path.exists(path):
        with open(path, "rb") as key_file:
            return key_file.read().strip()

    if not create:
        return None

    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    key = _generate_master_key()
    # O_EXCL: never clobber a key another navi process just created.
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
    except FileExistsError:
        with open(path, "rb") as key_file:
            return key_file.read().strip()
    with os.fdopen(fd, "wb") as key_file:
        key_file.write(key)
    return key


def _master_bytes(master_key):
    try:
        raw = base64.urlsafe_b64decode(master_key)
    except (binascii.Error, ValueError) as err:
        raise KeyDecryptionError("The navi encryption key is not valid base64: {}".format(err))
    if len(raw) != 32:
        raise KeyDecryptionError("The navi encryption key must be 32 bytes (urlsafe base64), "
                                 "got {} bytes".format(len(raw)))
    return raw


def _aesgcm(master_key):
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=HKDF_INFO).derive(_master_bytes(master_key))
    return AESGCM(derived)


def _missing_key_error():
    return KeyDecryptionError("navi.db holds encrypted API keys but no encryption key was found "
                              "(set NAVI_ENCRYPTION_KEY or NAVI_KEY_FILE, or expected {})".format(
                                  _key_file_path()))


def is_encrypted(value):
    """True for values in the current AES-256-GCM format."""
    return isinstance(value, str) and value.startswith(ENC_PREFIX)


def _is_legacy_fernet(value):
    return isinstance(value, str) and value.startswith(LEGACY_FERNET_PREFIX)


def encrypt_value(value, field):
    aesgcm = _aesgcm(_load_or_create_master_key())
    nonce = os.urandom(NONCE_SIZE)
    sealed = aesgcm.encrypt(nonce, value.encode(), field.encode())
    return ENC_PREFIX + base64.urlsafe_b64encode(nonce + sealed).decode()


def decrypt_value(value, field):
    if not (is_encrypted(value) or _is_legacy_fernet(value)):
        return value  # legacy plaintext row

    master_key = _load_or_create_master_key(create=False)
    if master_key is None:
        raise _missing_key_error()

    if _is_legacy_fernet(value):
        try:
            return Fernet(master_key).decrypt(value[len(LEGACY_FERNET_PREFIX):].encode()).decode()
        except (ValueError, TypeError) as err:
            raise KeyDecryptionError("The navi encryption key is not valid: {}".format(err))
        except InvalidToken:
            raise KeyDecryptionError("The API keys in navi.db were encrypted with a different encryption key")

    try:
        blob = base64.urlsafe_b64decode(value[len(ENC_PREFIX):].encode())
    except (binascii.Error, ValueError):
        raise KeyDecryptionError("The API keys in navi.db are corrupted")
    if len(blob) <= NONCE_SIZE:
        raise KeyDecryptionError("The API keys in navi.db are corrupted")
    try:
        return _aesgcm(master_key).decrypt(blob[:NONCE_SIZE], blob[NONCE_SIZE:], field.encode()).decode()
    except InvalidTag:
        raise KeyDecryptionError("The API keys in navi.db were encrypted with a different encryption key")


def store_keys(access_key, secret_key, database=DATABASE):
    """Replace the stored key pair with an encrypted one."""
    row = (encrypt_value(access_key, "access_key"), encrypt_value(secret_key, "secret_key"))
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("DELETE from keys")
        cur.execute("INSERT into keys(access_key, secret_key) VALUES(?,?)", row)
    conn.close()


def load_keys(database=DATABASE):
    """Return the decrypted (access_key, secret_key), or None when no keys are stored.

    Raises sqlite3.Error if the keys table does not exist and KeyDecryptionError
    if the stored keys cannot be decrypted. Plaintext and Fernet rows are migrated
    to AES-256-GCM.
    """
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("SELECT access_key, secret_key from keys;")
        rows = cur.fetchall()
    conn.close()
    if not rows:
        return None

    # Every reader historically used the last row.
    stored_access, stored_secret = rows[-1]
    access_key = decrypt_value(stored_access, "access_key")
    secret_key = decrypt_value(stored_secret, "secret_key")

    if not (is_encrypted(stored_access) and is_encrypted(stored_secret)):
        try:
            store_keys(access_key, secret_key, database=database)
        except Exception:
            # Migration is best effort (e.g. read-only db); the keys still work.
            pass

    return access_key, secret_key


def require_keys(database=DATABASE):
    """load_keys() for CLI paths: prints a clear message and exits when keys are unusable."""
    try:
        keys = load_keys(database=database)
    except KeyDecryptionError as err:
        warn_once(err)
        exit()
    except Exception:
        keys = None
    if not keys:
        click.echo("\nYou don't have any API keys!  Please run 'navi config keys'\n")
        exit()
    return keys


# --- Other secrets kept in navi.db -------------------------------------------------
# The Resend API key, the SMTP password and the SSH service-account credentials use the same AES-256-GCM
# scheme. Each value is bound to its "table.column" name. Empty values are stored as-is.

def seal(value, field):
    """Encrypt a secret for storage; None and empty strings are stored unchanged."""
    if not value:
        return value
    return encrypt_value(value, field)


def unseal(value, field):
    """Decrypt a stored secret; plaintext from older versions is returned unchanged."""
    if not value:
        return value
    return decrypt_value(value, field)


def _needs_migration(*values):
    return any(value and not is_encrypted(value) for value in values)


def store_resend(api_key, from_email, database=DATABASE):
    """Replace the Resend settings, encrypting the API key."""
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("DROP TABLE IF EXISTS resend")
        cur.execute("CREATE TABLE IF NOT EXISTS resend (api_key text, from_email text)")
        cur.execute("INSERT into resend(api_key, from_email) VALUES(?,?)",
                    (seal(api_key, "resend.api_key"), from_email))
    conn.close()


def load_resend_key(database=DATABASE):
    """Return the decrypted Resend API key, or None. Plaintext keys are migrated."""
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("SELECT api_key, from_email from resend;")
        rows = cur.fetchall()
    conn.close()
    if not rows:
        return None
    stored_key, from_email = rows[0]
    api_key = unseal(stored_key, "resend.api_key")
    if _needs_migration(stored_key):
        try:
            store_resend(api_key, from_email, database=database)
        except Exception:
            pass
    return api_key


def store_ssh(username, password, key_file, database=DATABASE):
    """Replace the SSH service account, encrypting the password and the key file path."""
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("DROP TABLE IF EXISTS ssh")
        cur.execute("CREATE TABLE IF NOT EXISTS ssh (username text, password text, key_file text)")
        cur.execute("INSERT into ssh(username, password, key_file) VALUES(?,?,?)",
                    (username, seal(password, "ssh.password"), seal(key_file, "ssh.key_file")))
    conn.close()


def load_ssh(database=DATABASE):
    """Return decrypted (username, password, key_file), or None.

    Reads the current 3-column ssh table and the older 2-column one (no key_file).
    Plaintext values are migrated to the current encrypted 3-column table.
    """
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        columns = [row[1] for row in cur.execute("PRAGMA table_info(ssh);").fetchall()]
        if not columns:
            rows = []
        elif "key_file" in columns:
            rows = cur.execute("SELECT username, password, key_file from ssh;").fetchall()
        else:
            rows = [row + (None,) for row in cur.execute("SELECT username, password from ssh;").fetchall()]
    conn.close()
    if not rows:
        return None
    username, stored_password, stored_key_file = rows[0]
    password = unseal(stored_password, "ssh.password")
    key_file = unseal(stored_key_file, "ssh.key_file")
    if _needs_migration(stored_password, stored_key_file):
        try:
            store_ssh(username, password, key_file, database=database)
        except Exception:
            pass
    return username, password, key_file


def store_smtp(server, port, email, password, database=DATABASE):
    """Replace the SMTP settings, encrypting the mailbox password."""
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("DROP TABLE IF EXISTS smtp")
        cur.execute("CREATE TABLE IF NOT EXISTS smtp (server text, port text, email text, password text)")
        cur.execute("INSERT into smtp(server, port, email, password) VALUES(?,?,?,?)",
                    (server, port, email, seal(password, "smtp.password")))
    conn.close()


def load_smtp(database=DATABASE):
    """Return decrypted (server, port, email, password), or None. Plaintext passwords are migrated."""
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        cur.execute("SELECT server, port, email, password from smtp;")
        rows = cur.fetchall()
    conn.close()
    if not rows:
        return None
    server, port, email, stored_password = rows[0]
    password = unseal(stored_password, "smtp.password")
    if _needs_migration(stored_password):
        try:
            store_smtp(server, port, email, password, database=database)
        except Exception:
            pass
    return server, port, email, password


# --- Changing the master key --------------------------------------------------------
# Every encrypted column, and the associated-data name it was sealed with.
SECRET_COLUMNS = {
    "keys": {"access_key": "access_key", "secret_key": "secret_key"},
    "resend": {"api_key": "resend.api_key"},
    "smtp": {"password": "smtp.password"},
    "ssh": {"password": "ssh.password", "key_file": "ssh.key_file"},
}


def rotate_master_key(new_key=None, database=DATABASE):
    """Re-encrypt every stored secret under a new master key, all or nothing.

    new_key is urlsafe-base64 of 32 bytes; a random one is generated when omitted.
    With NAVI_ENCRYPTION_KEY set, only navi.db changes and the caller must put the
    returned key in the environment. Otherwise the key file is replaced and the old
    file is kept beside it as <name>.old.

    Returns (new_key, old_key_backup_path or None, secret_count).
    """
    global _override_master_key
    new_key = (new_key.strip().encode() if isinstance(new_key, str) else new_key) or _generate_master_key()
    _master_bytes(new_key)  # validate before touching anything
    using_env = bool(os.environ.get("NAVI_ENCRYPTION_KEY"))

    conn = new_db_connection(database)
    # Decrypt everything with the current key first: a single failure aborts before any write.
    plan = []
    with conn:
        cur = conn.cursor()
        for table, columns in SECRET_COLUMNS.items():
            present = [row[1] for row in cur.execute("PRAGMA table_info({});".format(table)).fetchall()]
            cols = [c for c in columns if c in present]
            if not cols:
                continue
            for row in cur.execute("SELECT rowid, {} from {};".format(", ".join(cols), table)).fetchall():
                rowid, values = row[0], row[1:]
                clear = [unseal(value, columns[col]) for col, value in zip(cols, values)]
                plan.append((table, cols, rowid, clear))

    path = None if using_env else _key_file_path()
    staged = path + ".new" if path else None
    if staged:
        directory = os.path.dirname(staged)
        if directory:
            os.makedirs(directory, mode=0o700, exist_ok=True)
        if os.path.exists(staged):
            os.remove(staged)
        fd = os.open(staged, os.O_WRONLY | os.O_CREAT | os.O_EXCL, stat.S_IRUSR | stat.S_IWUSR)
        with os.fdopen(fd, "wb") as key_file:
            key_file.write(new_key)

    count = 0
    _override_master_key = new_key
    try:
        with conn:  # one transaction: commits only if every row is rewritten
            cur = conn.cursor()
            for table, cols, rowid, clear in plan:
                sealed = [seal(value, SECRET_COLUMNS[table][col]) for col, value in zip(cols, clear)]
                count += sum(1 for value in clear if value)
                cur.execute("UPDATE {} SET {} WHERE rowid=?".format(
                    table, ", ".join("{}=?".format(c) for c in cols)), sealed + [rowid])
    except Exception:
        if staged and os.path.exists(staged):
            os.remove(staged)
        raise
    finally:
        _override_master_key = None
        conn.close()

    backup = None
    if path:
        if os.path.exists(path):
            backup = path + ".old"
            os.replace(path, backup)
        os.replace(staged, path)
    return new_key.decode(), backup, count
