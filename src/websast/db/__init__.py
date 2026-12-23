"""Configure PostgreSQL connections and transactional sessions."""

import os
from functools import lru_cache

from sqlalchemy import create_engine
from sqlalchemy.engine import URL, Engine
from sqlalchemy.orm import Session, sessionmaker


def database_url() -> str | URL:
    url = os.environ.get("WEBSAST_DATABASE_URL")
    if url:
        return url
    return URL.create(
        "postgresql+psycopg",
        username=os.environ.get("POSTGRES_USER", "websast"),
        password=os.environ.get("POSTGRES_PASSWORD", "websast-local"),
        host=os.environ.get("POSTGRES_HOST", "127.0.0.1"),
        database=os.environ.get("POSTGRES_DB", "websast"),
    )


@lru_cache(maxsize=1)
def engine() -> Engine:
    return create_engine(database_url(), pool_pre_ping=True)


@lru_cache(maxsize=1)
def sessions() -> sessionmaker[Session]:
    return sessionmaker(engine(), expire_on_commit=False)
