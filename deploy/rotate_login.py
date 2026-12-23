#!/usr/bin/env python3
import os
import secrets
import string
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import app

alphabet = string.ascii_letters + string.digits + "!@#$%*-_"
while True:
    password = "".join(secrets.choice(alphabet) for _ in range(20))
    if app.password_strong_enough(password):
        break

store = app.load_store()
salt = secrets.token_hex(16)
store["username"] = app.DEFAULT_USERNAME
store["password_salt"] = salt
store["password_hash"] = app.hash_password(password, salt)
app.save_store(store)

note = os.path.join(app.DATA_DIR, "login.txt")
with open(note, "w") as fh:
    fh.write("username=%s\npassword=%s\n" % (app.DEFAULT_USERNAME, password))
try:
    os.chmod(note, 0o600)
    os.chmod(app.STORE_PATH, 0o600)
except OSError:
    pass
print("rotated")
