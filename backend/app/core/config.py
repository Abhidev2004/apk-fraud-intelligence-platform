"""
config.py — Canonical settings for the platform.

Merges and extends app/core/settings.py with the additional keys requested
for this phase (API keys, risk thresholds, MinIO access credentials).

The existing ``settings`` singleton in app/core/settings.py is re-exported
here so the rest of the codebase can import from one place::

    from app.core.config import settings
"""
from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # ── App ──────────────────────────────────────────────────────────────────
    APP_ENV: str = "development"
    DEBUG: bool = False
    VERSION: str = "0.1.0"
    SECRET_KEY: str = "change_me"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    CORS_ORIGINS: str = "http://localhost:3000"

    # ── PostgreSQL ───────────────────────────────────────────────────────────
    DATABASE_URL: str = Field(
        default="postgresql+asyncpg://analyst:changeme@localhost:5432/apkfraud",
        description="Async SQLAlchemy / asyncpg connection string.",
    )

    # ── Redis / Celery ───────────────────────────────────────────────────────
    REDIS_URL: str = "redis://redis:6379/0"
    CELERY_BROKER_URL: str = "redis://redis:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://redis:6379/1"

    # ── Neo4j ────────────────────────────────────────────────────────────────
    NEO4J_URI: str = "bolt://neo4j:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "fraudplatform123"

    # ── MinIO ────────────────────────────────────────────────────────────────
    MINIO_ENDPOINT: str = "minio:9000"
    # MinIO uses root user/password as access/secret key for the S3 API
    MINIO_ACCESS_KEY: str = Field(default="minioadmin", alias="MINIO_ROOT_USER")
    MINIO_SECRET_KEY: str = Field(default="changeme",   alias="MINIO_ROOT_PASSWORD")
    MINIO_USE_SSL: bool = False
    MINIO_BUCKET_APKS: str = "apk-uploads"
    MINIO_BUCKET_REPORTS: str = "analysis-reports"
    MINIO_BUCKET_MODELS: str = "ml-models"

    # ── MobSF ────────────────────────────────────────────────────────────────
    MOBSF_URL: str = "http://mobsf:8000"
    MOBSF_API_KEY: str = ""

    # ── External enrichment APIs ─────────────────────────────────────────────
    ANTHROPIC_API_KEY: str = ""
    VIRUSTOTAL_API_KEY: str = ""
    URLSCAN_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""
    INTELOWL_URL: str = ""
    INTELOWL_TOKEN: str = ""

    # ── Risk thresholds ───────────────────────────────────────────────────────
    RISK_HIGH_THRESHOLD: float = 70.0
    RISK_MEDIUM_THRESHOLD: float = 40.0

    # ── Upload limits ─────────────────────────────────────────────────────────
    MAX_UPLOAD_BYTES: int = 100 * 1024 * 1024   # 100 MB

    # ── Logging / monitoring ──────────────────────────────────────────────────
    LOG_LEVEL: str = "INFO"
    SENTRY_DSN: str = ""
    ENABLE_METRICS: bool = True

    # ── Computed helpers ──────────────────────────────────────────────────────
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
        populate_by_name=True,   # allow both field name and alias
    )

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    def risk_level_from_score(self, score: float) -> str:
        if score >= self.RISK_HIGH_THRESHOLD:
            return "CRITICAL" if score >= 90 else "HIGH"
        if score >= self.RISK_MEDIUM_THRESHOLD:
            return "MEDIUM"
        return "LOW"


settings = Settings()
