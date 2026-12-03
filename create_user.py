"""CLI helper to create (or update) Admin / Student accounts.

Usage:
    python create_user.py --role admin --email owner@example.com --name "Owner"
    python create_user.py --role student --email jane@example.com --name "Jane Doe" --password "s3cret!"
Omit --password to be prompted securely. Use --update to reset an existing account.
"""
import argparse
import getpass
import sys

from main import ensure_indexes, find_user, get_db, hash_password, norm_email, now


def main():
    p = argparse.ArgumentParser(description="Create a QuizCore account")
    p.add_argument("--role", choices=["admin", "student"], required=True)
    p.add_argument("--email", required=True, help="Username (any text, e.g. an email)")
    p.add_argument("--name", required=True, help="Full name")
    p.add_argument("--password", help="Password (prompted if omitted)")
    p.add_argument("--update", action="store_true", help="Overwrite name/role/password if the account exists")
    p.add_argument("--print-only", action="store_true",
                   help="Do not touch the database; print a JSON document to paste into MongoDB Atlas")
    a = p.parse_args()

    email = norm_email(a.email)
    password = a.password
    if not password:
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Confirm password: "):
            sys.exit("Passwords do not match.")
    if len(password) < 6:
        sys.exit("Password must be at least 6 characters.")

    if a.print_only:
        import json
        print(json.dumps({"email": email, "name": a.name.strip(), "role": a.role,
                          "password_hash": hash_password(password), "created_at": {"$date": now().isoformat()}}, indent=2))
        return

    ensure_indexes()
    users = get_db().users
    doc = {"name": a.name.strip(), "role": a.role, "password_hash": hash_password(password)}
    existing = find_user(email)
    if existing:
        if not a.update:
            sys.exit(f"Account {email} already exists. Use --update to overwrite it.")
        users.update_one({"_id": existing["_id"]}, {"$set": doc})
        print(f"Updated {a.role} account: {email}")
    else:
        users.insert_one({"email": email, "created_at": now(), **doc})
        print(f"Created {a.role} account: {email}")


if __name__ == "__main__":
    main()
