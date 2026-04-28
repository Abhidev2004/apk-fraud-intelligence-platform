"""Initial schema — all tables, ENUMs, indexes, and FKs.

Revision ID: 0001
Revises:
Create Date: 2026-04-28 00:00:00.000000 UTC
"""
from __future__ import annotations

from typing import Sequence, Union
import uuid

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql
from alembic import op

revision: str = "0001"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


# ---------------------------------------------------------------------------
# upgrade
# ---------------------------------------------------------------------------
def upgrade() -> None:
    # ── ENUM types ────────────────────────────────────────────────────────────
    analysis_status_enum = postgresql.ENUM(
        "pending", "analyzing", "complete", "failed",
        name="analysis_status_enum",
        create_type=True,
    )
    risk_level_enum = postgresql.ENUM(
        "LOW", "MEDIUM", "HIGH", "CRITICAL",
        name="risk_level_enum",
        create_type=True,
    )
    campaign_status_enum = postgresql.ENUM(
        "active", "dormant", "disrupted",
        name="campaign_status_enum",
        create_type=True,
    )
    url_type_enum = postgresql.ENUM(
        "c2", "download", "phishing", "api", "unknown",
        name="url_type_enum",
        create_type=True,
    )
    alert_severity_enum = postgresql.ENUM(
        "INFO", "MEDIUM", "HIGH", "CRITICAL",
        name="alert_severity_enum",
        create_type=True,
    )

    # ── campaigns ─────────────────────────────────────────────────────────────
    op.create_table(
        "campaigns",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("label", sa.String(100), nullable=True, unique=True),
        sa.Column("targeted_brands", postgresql.JSONB(), nullable=True),
        sa.Column(
            "apk_count", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "status",
            campaign_status_enum,
            nullable=True,
            server_default="active",
        ),
        sa.Column("tlsh_centroid", sa.Text(), nullable=True),
        sa.Column("summary", sa.Text(), nullable=True),
        # TimestampMixin
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
    )
    op.create_index("ix_campaigns_status", "campaigns", ["status"])
    op.create_index("ix_campaigns_first_seen", "campaigns", ["first_seen"])

    # ── apk_samples ───────────────────────────────────────────────────────────
    op.create_table(
        "apk_samples",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("sha256", sa.String(64), nullable=False),
        sa.Column("sha1", sa.String(40), nullable=True),
        sa.Column("md5", sa.String(32), nullable=True),
        sa.Column("file_name", sa.String(255), nullable=True),
        sa.Column("package_name", sa.String(255), nullable=True),
        sa.Column("app_name", sa.String(255), nullable=True),
        sa.Column("version_name", sa.String(50), nullable=True),
        sa.Column("version_code", sa.Integer(), nullable=True),
        sa.Column("file_size", sa.BigInteger(), nullable=True),
        sa.Column("minio_path", sa.String(500), nullable=True),
        sa.Column(
            "analysis_status",
            analysis_status_enum,
            nullable=False,
            server_default="pending",
        ),
        sa.Column("risk_score", sa.Float(), nullable=True),
        sa.Column("risk_level", risk_level_enum, nullable=True),
        sa.Column(
            "campaign_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        # TimestampMixin
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint("sha256", name="uq_apk_samples_sha256"),
        sa.ForeignKeyConstraint(
            ["campaign_id"],
            ["campaigns.id"],
            name="fk_apk_samples_campaign_id",
            ondelete="SET NULL",
        ),
    )
    op.create_index(
        "ix_apk_samples_sha256", "apk_samples", ["sha256"], unique=True
    )
    op.create_index("ix_apk_samples_package_name", "apk_samples", ["package_name"])
    op.create_index(
        "ix_apk_samples_analysis_status", "apk_samples", ["analysis_status"]
    )
    op.create_index("ix_apk_samples_risk_level", "apk_samples", ["risk_level"])
    op.create_index("ix_apk_samples_campaign_id", "apk_samples", ["campaign_id"])
    op.create_index("ix_apk_samples_created_at", "apk_samples", ["created_at"])

    # ── certificates ──────────────────────────────────────────────────────────
    op.create_table(
        "certificates",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("sha1", sa.String(40), nullable=False),
        sa.Column("sha256", sa.String(64), nullable=True),
        sa.Column("subject_cn", sa.String(255), nullable=True),
        sa.Column("issuer_cn", sa.String(255), nullable=True),
        sa.Column("valid_from", sa.DateTime(timezone=True), nullable=True),
        sa.Column("valid_to", sa.DateTime(timezone=True), nullable=True),
        sa.Column("is_self_signed", sa.Boolean(), nullable=True),
        sa.Column(
            "is_known_malicious",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "apk_count", sa.Integer(), nullable=False, server_default="0"
        ),
        sa.UniqueConstraint("sha1", name="uq_certificates_sha1"),
    )
    op.create_index(
        "ix_certificates_sha1", "certificates", ["sha1"], unique=True
    )
    op.create_index(
        "ix_certificates_is_known_malicious",
        "certificates",
        ["is_known_malicious"],
    )
    op.create_index(
        "ix_certificates_is_self_signed", "certificates", ["is_self_signed"]
    )

    # ── apk_certificates (join) ────────────────────────────────────────────────
    op.create_table(
        "apk_certificates",
        sa.Column("apk_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("cert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.PrimaryKeyConstraint("apk_id", "cert_id", name="pk_apk_certificates"),
        sa.ForeignKeyConstraint(
            ["apk_id"],
            ["apk_samples.id"],
            name="fk_apk_certificates_apk_id",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["cert_id"],
            ["certificates.id"],
            name="fk_apk_certificates_cert_id",
            ondelete="CASCADE",
        ),
    )

    # ── extracted_urls ────────────────────────────────────────────────────────
    op.create_table(
        "extracted_urls",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("apk_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("url", sa.Text(), nullable=False),
        sa.Column("domain", sa.String(255), nullable=True),
        sa.Column("ip_address", postgresql.INET(), nullable=True),
        sa.Column(
            "url_type",
            url_type_enum,
            nullable=False,
            server_default="unknown",
        ),
        sa.Column("abuse_score", sa.Integer(), nullable=True),
        sa.Column("is_known_phishing", sa.Boolean(), nullable=True),
        sa.Column("virustotal_detections", sa.Integer(), nullable=True),
        sa.Column("urlscan_uuid", sa.String(50), nullable=True),
        sa.Column("enriched_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["apk_id"],
            ["apk_samples.id"],
            name="fk_extracted_urls_apk_id",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_extracted_urls_apk_id", "extracted_urls", ["apk_id"])
    op.create_index("ix_extracted_urls_domain", "extracted_urls", ["domain"])
    op.create_index(
        "ix_extracted_urls_url_type", "extracted_urls", ["url_type"]
    )
    op.create_index(
        "ix_extracted_urls_is_known_phishing",
        "extracted_urls",
        ["is_known_phishing"],
    )

    # ── risk_factors ──────────────────────────────────────────────────────────
    op.create_table(
        "risk_factors",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("apk_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("factor_type", sa.String(100), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "score_contribution",
            sa.Float(),
            nullable=False,
            server_default="0.0",
        ),
        sa.Column("evidence", postgresql.JSONB(), nullable=True),
        sa.ForeignKeyConstraint(
            ["apk_id"],
            ["apk_samples.id"],
            name="fk_risk_factors_apk_id",
            ondelete="CASCADE",
        ),
    )
    op.create_index("ix_risk_factors_apk_id", "risk_factors", ["apk_id"])
    op.create_index(
        "ix_risk_factors_factor_type", "risk_factors", ["factor_type"]
    )

    # ── alerts ────────────────────────────────────────────────────────────────
    op.create_table(
        "alerts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("alert_type", sa.String(100), nullable=False),
        sa.Column(
            "severity",
            alert_severity_enum,
            nullable=False,
            server_default="INFO",
        ),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column(
            "related_apk_id", postgresql.UUID(as_uuid=True), nullable=True
        ),
        sa.Column(
            "related_campaign_id",
            postgresql.UUID(as_uuid=True),
            nullable=True,
        ),
        sa.Column(
            "is_acknowledged",
            sa.Boolean(),
            nullable=False,
            server_default="false",
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.ForeignKeyConstraint(
            ["related_apk_id"],
            ["apk_samples.id"],
            name="fk_alerts_related_apk_id",
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["related_campaign_id"],
            ["campaigns.id"],
            name="fk_alerts_related_campaign_id",
            ondelete="SET NULL",
        ),
    )
    op.create_index("ix_alerts_alert_type", "alerts", ["alert_type"])
    op.create_index("ix_alerts_severity", "alerts", ["severity"])
    op.create_index(
        "ix_alerts_is_acknowledged", "alerts", ["is_acknowledged"]
    )
    op.create_index(
        "ix_alerts_related_apk_id", "alerts", ["related_apk_id"]
    )
    op.create_index(
        "ix_alerts_related_campaign_id", "alerts", ["related_campaign_id"]
    )
    op.create_index("ix_alerts_created_at", "alerts", ["created_at"])

    # ── golden_master ─────────────────────────────────────────────────────────
    op.create_table(
        "golden_master",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            primary_key=True,
            server_default=sa.text("gen_random_uuid()"),
        ),
        sa.Column("brand_name", sa.String(100), nullable=False),
        sa.Column("package_name", sa.String(255), nullable=False),
        sa.Column("icon_phash", sa.String(64), nullable=True),
        sa.Column("sha256_official", sa.String(64), nullable=True),
        sa.Column("play_store_url", sa.String(500), nullable=True),
        sa.Column(
            "added_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.text("now()"),
        ),
        sa.UniqueConstraint(
            "package_name", name="uq_golden_master_package_name"
        ),
    )
    op.create_index(
        "ix_golden_master_brand_name", "golden_master", ["brand_name"]
    )
    op.create_index(
        "ix_golden_master_sha256_official",
        "golden_master",
        ["sha256_official"],
    )


# ---------------------------------------------------------------------------
# downgrade
# ---------------------------------------------------------------------------
def downgrade() -> None:
    # Drop tables in reverse FK dependency order
    op.drop_table("golden_master")
    op.drop_table("alerts")
    op.drop_table("risk_factors")
    op.drop_table("extracted_urls")
    op.drop_table("apk_certificates")
    op.drop_table("certificates")
    op.drop_table("apk_samples")
    op.drop_table("campaigns")

    # Drop ENUM types
    for enum_name in (
        "alert_severity_enum",
        "url_type_enum",
        "campaign_status_enum",
        "risk_level_enum",
        "analysis_status_enum",
    ):
        op.execute(f"DROP TYPE IF EXISTS {enum_name}")
