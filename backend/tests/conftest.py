"""
CyberShield AI — Pytest Configuration & Shared Fixtures

Provides isolated in-memory SQLite database sessions and FastAPI TestClient.
"""

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event as sa_event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base, get_db
from app.main import app
from app.models import User
from app.services.auth import get_current_user, hash_password

TEST_DATABASE_URL = "sqlite://"  # Pure in-memory SQLite database


@pytest.fixture(scope="session")
def test_engine():
    """Create a single in-memory SQLite engine reused across all tests."""
    engine = create_engine(
        TEST_DATABASE_URL,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @sa_event.listens_for(engine, "connect")
    def set_sqlite_pragma(dbapi_conn, _):
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)


@pytest.fixture()
def db_session(test_engine):
    """
    Yield a database session that is rolled back after each test
    to keep tests strictly isolated from one another.
    """
    TestingSession = sessionmaker(bind=test_engine, autocommit=False, autoflush=False)
    connection = test_engine.connect()
    transaction = connection.begin()
    session = TestingSession(bind=connection)

    yield session

    session.close()
    transaction.rollback()
    connection.close()


@pytest.fixture()
def test_user(db_session):
    """Create a persistent test analyst in the database."""
    user = User(
        id="usr-test-001",
        username="rajratna",
        email="rajratna@cybershield.local",
        hashed_password=hash_password("CyberShield2026!Secure"),
        full_name="Rajratna",
        role="Project Owner",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def admin_user(db_session):
    """Admin role test user."""
    user = User(
        id="usr-admin-001",
        username="admin_raj",
        email="admin_raj@cybershield.local",
        hashed_password=hash_password("CyberShield2026!Admin"),
        full_name="Rajratna Admin",
        role="admin",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def analyst_user(db_session):
    """Security Analyst role test user."""
    user = User(
        id="usr-analyst-001",
        username="analyst_sam",
        email="analyst_sam@cybershield.local",
        hashed_password=hash_password("CyberShield2026!Analyst"),
        full_name="Sam Analyst",
        role="security_analyst",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def viewer_user(db_session):
    """Viewer role test user (read-only)."""
    user = User(
        id="usr-viewer-001",
        username="viewer_val",
        email="viewer_val@cybershield.local",
        hashed_password=hash_password("CyberShield2026!Viewer"),
        full_name="Valerie Viewer",
        role="viewer",
        is_active=True,
    )
    db_session.add(user)
    db_session.commit()
    db_session.refresh(user)
    return user


@pytest.fixture()
def client(db_session, test_user):
    """
    FastAPI TestClient with the database and auth dependency overridden
    to use the isolated test session and default authenticated user (admin).
    """
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: test_user
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def admin_client(db_session, admin_user):
    """TestClient authenticated as an Admin."""
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: admin_user
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def analyst_client(db_session, analyst_user):
    """TestClient authenticated as a Security Analyst."""
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: analyst_user
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def viewer_client(db_session, viewer_user):
    """TestClient authenticated as a Read-Only Viewer."""
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides[get_current_user] = lambda: viewer_user
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture()
def unauthenticated_client(db_session):
    """
    FastAPI TestClient with database overridden but NO auth override,
    strictly testing raw token and header enforcement.
    """
    app.dependency_overrides[get_db] = lambda: db_session
    app.dependency_overrides.pop(get_current_user, None)
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()

