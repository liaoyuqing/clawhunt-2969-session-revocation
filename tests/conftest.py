from __future__ import annotations

import os
import secrets

# setdefault so the same suite can run against PostgreSQL 16
# (DATABASE_URL=postgresql+psycopg://... pytest tests).
os.environ.setdefault("DATABASE_URL", "sqlite+pysqlite://")
os.environ["JWT_SECRET"] = "unit-test-" + secrets.token_urlsafe(32)
os.environ["BCRYPT_ROUNDS"] = "4"
os.environ["ACCESS_TTL_SECONDS"] = "300"
os.environ["AUTO_CREATE_TABLES"] = "false"
os.environ["TRUST_PROXY_HEADERS"] = "true"  # test-only: AC4 forges X-Forwarded-For

import pytest
from fastapi.testclient import TestClient

from app.db import SessionLocal, engine
from app.main import app
from app.models import Base, User, new_id
from app.redis_store import get_store
from app.security import hash_password
from helpers import ADMIN_EMAIL, DEMO_SECRET, STAFF_EMAIL


@pytest.fixture()
def db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    get_store().flushdb()
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def seeded(db):
    org_id = new_id()
    site_id = new_id()
    admin = User(
        id=new_id(),
        org_id=org_id,
        site_id=site_id,
        email=ADMIN_EMAIL,
        display_name="Ada Admin",
        password_hash=hash_password(DEMO_SECRET),
        roles=["admin"],
        role_version=1,
        token_version=1,
        is_active=True,
    )
    staff = User(
        id=new_id(),
        org_id=org_id,
        site_id=site_id,
        email=STAFF_EMAIL,
        display_name="Sam Staff",
        password_hash=hash_password(DEMO_SECRET),
        roles=["staff"],
        role_version=1,
        token_version=1,
        is_active=True,
    )
    db.add_all([admin, staff])
    db.commit()
    return {
        "org_id": org_id,
        "site_id": site_id,
        "admin_id": admin.id,
        "staff_id": staff.id,
        "password": DEMO_SECRET,
    }


@pytest.fixture()
def client():
    with TestClient(app) as test_client:
        yield test_client
