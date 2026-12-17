"""Alembic environment for SENTINEL X.

The URL comes from ``SENTINEL_DATABASE_URL`` (via app settings), never from
``alembic.ini``, so no credentials live in the repository. SQLite uses batch
mode so future column changes work without table rebuilds by hand.
"""

from __future__ import annotations

import os
import sys
from logging.config import fileConfig

from alembic import context

# Make the backend package importable when alembic runs from backend/.
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.core.config import get_settings  # noqa: E402
from app.db import build_engine  # noqa: E402
from app.models import Base  # noqa: E402

config = context.config
if config.config_file_name is not None:
    fileConfig(config.config_file_name)

settings = get_settings()
database_url = config.get_main_option("sqlalchemy.url") or settings.database_url
is_sqlite = database_url.startswith("sqlite")

target_metadata = Base.metadata

# SQLite cannot ALTER most things; batch mode recreates tables safely.
COMMON_OPTS = {
    "target_metadata": target_metadata,
    "compare_type": True,
    "compare_server_default": True,
    "render_as_batch": is_sqlite,
}


def run_migrations_offline() -> None:
    context.configure(
        url=database_url,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        **COMMON_OPTS,
    )
    with context.begin_transaction():
        context.run_migrations()


def run_migrations_online() -> None:
    engine = build_engine(database_url)
    try:
        with engine.connect() as connection:
            context.configure(connection=connection, **COMMON_OPTS)
            with context.begin_transaction():
                context.run_migrations()
    finally:
        engine.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    run_migrations_online()
