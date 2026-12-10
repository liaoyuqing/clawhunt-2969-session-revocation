from __future__ import annotations

from datetime import datetime

from sqlalchemy import update
from sqlalchemy.orm import Session

from ..models import AuthSession, utcnow


def rotate_refresh_token(
    db: Session,
    session_id: str,
    old_digest: str,
    new_digest: str,
    *,
    ip: str | None = None,
    now: datetime | None = None,
) -> bool:
    """Atomically rotate a refresh token with a single conditional UPDATE.

    The compare-and-swap is done by the database: the row is only updated while
    it still holds the digest the caller presented and the session is not
    revoked. Two concurrent refreshes therefore cannot both win - the loser
    sees rowcount 0 and must treat its token as invalid. This needs no
    distributed lock and keeps the 14-day expiry semantics untouched.
    """
    moment = now or utcnow()
    result = db.execute(
        update(AuthSession)
        .where(
            AuthSession.id == session_id,
            AuthSession.refresh_token_hash == old_digest,
            AuthSession.revoked_at.is_(None),
        )
        .values(
            refresh_token_hash=new_digest,
            rotated_at=moment,
            last_seen_at=moment,
            ip=ip,
        )
    )
    db.commit()
    return result.rowcount == 1
