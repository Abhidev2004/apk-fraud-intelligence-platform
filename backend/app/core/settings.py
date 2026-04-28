"""
settings.py — Application configuration via pydantic-settings.

All values are read from environment variables or a .env file.
"""
from __future__ import annotations

from pydantic import AnyUrl, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # ── Database ────────────────────────────────────────────────────────────
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://analyst:changeme@localhost:5432/apkfraud",
        description="Async SQLAlchemy connection string (asyncpg dialect).",
    )

    # ── App ─────────────────────────────────────────────────────────────────
    APP_ENV: str = "development"
    DEBUG: bool = False
    SECRET_KEY: str = "change_me"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # ── Redis / Celery ───────────────────────────────────────────────────────
    REDIS_URL: str = "redis://redis:6379/0"
    CELERY_BROKER_URL: str = "redis://redis:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://redis:6379/1"

    # ── MinIO ────────────────────────────────────────────────────────────────
    MINIO_ENDPOINT: str = "minio:9000"
    MINIO_ROOT_USER: str = "minioadmin"
    MINIO_ROOT_PASSWORD: str = "changeme"
    MINIO_USE_SSL: bool = False
    MINIO_BUCKET_APKS: str = "apk-uploads"
    MINIO_BUCKET_REPORTS: str = "analysis-reports"
    MINIO_BUCKET_MODELS: str = "ml-models"

    # ── Neo4j ────────────────────────────────────────────────────────────────
    NEO4J_URI: str = "bolt://neo4j:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "fraudplatform123"

    # ── MobSF ────────────────────────────────────────────────────────────────
    MOBSF_URL: str = "http://mobsf:8000"
    MOBSF_API_KEY: str = ""

    # ── External enrichment ──────────────────────────────────────────────────
    VIRUSTOTAL_API_KEY: str = ""
    INTELOWL_URL: str = ""
    INTELOWL_TOKEN: str = ""

    # ── Logging ───────────────────────────────────────────────────────────────
    LOG_LEVEL: str = "INFO"
    SENTRY_DSN: str = ""
    ENABLE_METRICS: bool = True

    # ── CORS ─────────────────────────────────────────────────────────────────
    CORS_ORIGINS: str = "http://localhost:3000"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


settings = Settings()
