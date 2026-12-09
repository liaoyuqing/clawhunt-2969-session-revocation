#!/usr/bin/env python
"""Seed a fictional organisation plus one admin and one staff user.

The password is never stored in the repository: it comes from SEED_PASSWORD
or is generated and printed once. Emails and names are fictional.
"""
from __future__ import annotations

import os
import secrets
import sys
from pathlib import Path
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select

from app.db import SessionLocal, init_db
from app.models import User
from app.security import hash_password


def main() -> int:
    init_db()
    password = os.environ.get("SEED_PASSWORD")
    generated = password is None
    password = password or secrets.token_urlsafe(12)
    org_id = str(uuid4())
    site_id = str(uuid4())
    db = SessionLocal()
    try:
        for email, name, roles in [
            (os.environ.get("SEED_ADMIN_EMAIL", "admin@example.com"), "Ada Admin", ["admin"]),
            (os.environ.get("SEED_STAFF_EMAIL", "staff@example.com"), "Sam Staff", ["staff"]),
        ]:
            existing = db.scalars(select(User).where(User.email == email)).first()
            if existing is not None:
                print(f"exists email={email} id={existing.id}")
                continue
            user = User(
                id=str(uuid4()),
                org_id=org_id,
                site_id=site_id,
                email=email,
                display_name=name,
                password_hash=hash_password(password),
                roles=roles,
                role_version=1,
                token_version=1,
                is_active=True,
            )
            db.add(user)
            db.flush()
            print(f"created email={email} id={user.id} roles={roles}")
        db.commit()
    finally:
        db.close()
    if generated:
        print(f"generated_password={password}")
    print(f"org_id={org_id} site_id={site_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
