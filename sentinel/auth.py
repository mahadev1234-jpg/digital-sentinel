"""One local account. Create or reset it with: python -m sentinel.auth"""
import getpass, hashlib, secrets, time
from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from .core import connect

hasher = PasswordHasher()
DUMMY = hasher.hash("not-a-real-password")
SESSION = 8 * 3600
MAX_FAILS, LOCK = 5, 15 * 60

def setup(c):
    c.execute("CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY, hash TEXT, fails INT, locked REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, name TEXT, expires REAL)")

def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()

def create_user(name, password, db=None):
    if not name or len(password) < 12:
        raise ValueError("Use a username and a password of at least 12 characters")
    with connect(db) as c:
        setup(c)
        c.execute("DELETE FROM users")
        c.execute("DELETE FROM sessions")
        c.execute("INSERT INTO users VALUES (?,?,0,0)", (name, hasher.hash(password)))

def login(name, password, db=None):
    """Return a session token, or None. Locks after repeated failures."""
    with connect(db) as c:
        setup(c)
        user = c.execute("SELECT * FROM users WHERE name=?", (name,)).fetchone()
        locked = bool(user) and user["locked"] > time.time()
        try:
            hasher.verify(user["hash"] if user else DUMMY, password)
            correct = bool(user) and not locked
        except Argon2Error:
            correct = False
        if not correct:
            if user and not locked:
                fails = user["fails"] + 1
                until = time.time() + LOCK if fails >= MAX_FAILS else 0
                c.execute("UPDATE users SET fails=?, locked=? WHERE name=?",
                          (0 if until else fails, until, name))
            return None
        token = secrets.token_urlsafe(32)
        c.execute("UPDATE users SET fails=0, locked=0 WHERE name=?", (name,))
        c.execute("DELETE FROM sessions WHERE expires<?", (time.time(),))
        c.execute("INSERT INTO sessions VALUES (?,?,?)", (digest(token), name, time.time() + SESSION))
        return token

def valid(token, db=None):
    with connect(db) as c:
        setup(c)
        return bool(token) and c.execute("SELECT 1 FROM sessions WHERE id=? AND expires>?",
                                         (digest(token), time.time())).fetchone() is not None

def logout(token, db=None):
    with connect(db) as c:
        setup(c)
        c.execute("DELETE FROM sessions WHERE id=?", (digest(token),))

if __name__ == "__main__":
    name = input("Username: ").strip()
    first = getpass.getpass("Password (12+ characters, hidden): ")
    if first != getpass.getpass("Repeat password: "):
        raise SystemExit("Passwords do not match")
    try:
        create_user(name, first)
    except ValueError as e:
        raise SystemExit(str(e))
    print("Account saved.")
