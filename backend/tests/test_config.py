"""
CyberShield AI — Configuration & SQLite Path Consistency Tests (Phase 11 L4)

All tests use isolated temporary directories and never open or modify
existing development database files.
"""

from pathlib import Path

from app.config import (
    BACKEND_DIR,
    DEFAULT_DATABASE_URL,
    DEFAULT_SQLITE_DB_PATH,
    ENV_FILES,
    REPO_ROOT,
    Settings,
    resolve_database_url,
)


class TestDatabasePathResolution:
    def test_backend_dir_and_repo_root_are_absolute(self):
        assert BACKEND_DIR.is_absolute()
        assert REPO_ROOT.is_absolute()
        assert BACKEND_DIR == REPO_ROOT / "backend"
        assert DEFAULT_SQLITE_DB_PATH == BACKEND_DIR / "cybershield.db"

    def test_default_database_url_is_consistent_across_working_directories(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.delenv("DATABASE_URL", raising=False)
        expected = f"sqlite:///{(BACKEND_DIR / 'cybershield.db').as_posix()}"

        for cwd in (REPO_ROOT, BACKEND_DIR, tmp_path):
            monkeypatch.chdir(cwd)
            cfg = Settings(_env_file=None)
            assert cfg.DATABASE_URL == expected
            assert cfg.DATABASE_URL == DEFAULT_DATABASE_URL

    def test_relative_custom_sqlite_paths_resolve_against_backend_dir(
        self, monkeypatch, tmp_path
    ):
        monkeypatch.chdir(tmp_path)
        expected_custom = f"sqlite:///{(BACKEND_DIR / 'custom.db').resolve().as_posix()}"
        expected_nested = (
            f"sqlite:///{(BACKEND_DIR / 'data' / 'nested.db').resolve().as_posix()}?mode=ro"
        )

        monkeypatch.setenv("DATABASE_URL", "sqlite:///./custom.db")
        assert Settings(_env_file=None).DATABASE_URL == expected_custom

        monkeypatch.setenv("DATABASE_URL", "sqlite:///data/nested.db?mode=ro")
        assert Settings(_env_file=None).DATABASE_URL == expected_nested

    def test_in_memory_and_non_sqlite_urls_are_preserved(self, monkeypatch):
        cases = [
            ("sqlite://", "sqlite://"),
            ("sqlite:///:memory:", "sqlite:///:memory:"),
            ("postgresql://user:pass@localhost:5432/cybershield", "postgresql+psycopg://user:pass@localhost:5432/cybershield"),
            ("postgresql+psycopg://user:pass@localhost:5432/cybershield", "postgresql+psycopg://user:pass@localhost:5432/cybershield"),
            ("mysql+pymysql://user:pass@db.internal/cybershield", "mysql+pymysql://user:pass@db.internal/cybershield"),
        ]
        for raw_url, expected_url in cases:
            monkeypatch.setenv("DATABASE_URL", raw_url)
            assert Settings(_env_file=None).DATABASE_URL == expected_url

    def test_absolute_sqlite_path_is_preserved(self, tmp_path):
        abs_db = (tmp_path / "isolated.db").resolve()
        abs_url = f"sqlite:///{abs_db.as_posix()}"
        assert resolve_database_url(abs_url, BACKEND_DIR) == abs_url


class TestEnvFileResolutionAndPrecedence:
    def test_env_files_use_absolute_repo_root_then_backend_dir(self):
        assert ENV_FILES == (REPO_ROOT / ".env", BACKEND_DIR / ".env")
        assert all(isinstance(p, Path) and p.is_absolute() for p in ENV_FILES)

    def test_backend_env_overrides_root_env_and_os_env_overrides_both(
        self, monkeypatch, tmp_path
    ):
        root_env = tmp_path / "root.env"
        backend_env = tmp_path / "backend.env"

        root_env.write_text(
            "APP_NAME=FromRoot\nDATABASE_URL=sqlite:///./from_root.db\nDEBUG=true\n",
            encoding="utf-8",
        )
        backend_env.write_text(
            "DATABASE_URL=sqlite:///./from_backend.db\n",
            encoding="utf-8",
        )

        monkeypatch.delenv("APP_NAME", raising=False)
        monkeypatch.delenv("DATABASE_URL", raising=False)
        monkeypatch.delenv("DEBUG", raising=False)

        # Change CWD to verify absolute env_file paths work from anywhere
        other_cwd = tmp_path / "other"
        other_cwd.mkdir()
        monkeypatch.chdir(other_cwd)

        cfg = Settings(_env_file=(root_env, backend_env))
        assert cfg.APP_NAME == "FromRoot"
        assert cfg.DEBUG is True
        assert cfg.DATABASE_URL == (
            f"sqlite:///{(BACKEND_DIR / 'from_backend.db').resolve().as_posix()}"
        )

        # OS environment variable must override both .env files
        monkeypatch.setenv("DATABASE_URL", "sqlite:///./from_os_env.db")
        cfg_env = Settings(_env_file=(root_env, backend_env))
        assert cfg_env.DATABASE_URL == (
            f"sqlite:///{(BACKEND_DIR / 'from_os_env.db').resolve().as_posix()}"
        )
