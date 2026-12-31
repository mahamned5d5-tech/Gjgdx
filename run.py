#!/usr/bin/env python3
"""CyberSentinel runnable core entry point (stdlib only, Python 3.10+)."""
import argparse, getpass, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cyber_sentinel import auth as authmod
from cyber_sentinel.db import Database
from cyber_sentinel.server import serve

def main():
    ap = argparse.ArgumentParser(description="CyberSentinel Enterprise Ultimate (Phase 1-2 core)")
    ap.add_argument("--data-dir", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "data"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--create-admin", metavar="USERNAME", help="create an admin user and exit (prompts for password)")
    a = ap.parse_args()
    if a.create_admin:
        db = Database(os.path.join(a.data_dir, "cybersentinel.db"))
        pw = getpass.getpass("Admin password (min 8 chars): ")
        if pw != getpass.getpass("Repeat password: "):
            print("Passwords do not match."); return 2
        print(authmod.create_user(db, a.create_admin, pw, "admin"))
        return 0
    serve(a.data_dir, a.host, a.port)
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
