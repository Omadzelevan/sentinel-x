from __future__ import annotations

import logging
import os
import secrets
from contextlib import suppress

from sqlalchemy import func, select

from app.core.config import Settings
from app.core.security import hash_password, validate_password_strength
from app.models import Role, User

logger = logging.getLogger("sentinel.bootstrap")


def ensure_bootstrap_admin(db, settings: Settings) -> User | None:
    """Create the first administrator if the user table is empty.

    The generated password is never logged: it is written to
    ``<data_dir>/initial_admin_password.txt`` with owner-only permissions.
    """
    count = db.scalar(select(func.count()).select_from(User)) or 0
    if count:
        return None

    password = settings.bootstrap_admin_password
    generated = not password
    if generated:
        password = secrets.token_urlsafe(18)

    validate_password_strength(password, settings.password_min_length)
    user = User(
        username=settings.bootstrap_admin_username.strip(),
        email=settings.bootstrap_admin_email.strip().lower(),
        password_hash=hash_password(password),
        role=Role.ADMIN,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)

    if generated:
        target = settings.data_path() / "initial_admin_password.txt"
        target.write_text(
            "SENTINEL X initial administrator credentials\n"
            f"username: {user.username}\n"
            f"password: {password}\n\n"
            "Change this password after the first login and delete this file.\n",
            encoding="utf-8",
        )
        with suppress(OSError):  # pragma: no cover - Windows ACLs differ
            os.chmod(target, 0o600)
        logger.warning(
            "Bootstrapped administrator '%s'. Password written to %s (delete after first login).",
            user.username,
            target,
        )
    else:
        logger.info("Bootstrapped administrator '%s' from SENTINEL_BOOTSTRAP_ADMIN_PASSWORD", user.username)
    return user
