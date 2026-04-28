"""Add tlsh_hash, icon_phash, analysis_results to apk_samples

Revision ID: 0002
Revises: 0001
Create Date: 2026-04-28

These columns power the ML campaign clustering pipeline:
- tlsh_hash         → TLSH distance matrix (compute_tlsh_matrix)
- icon_phash        → perceptual hash for brand impersonation detection
- analysis_results  → Androguard code features blob (class_names, permissions,
                      api_calls) consumed by compute_code_feature_similarity
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "apk_samples",
        sa.Column(
            "tlsh_hash",
            sa.String(128),
            nullable=True,
            comment="TLSH locality-sensitive hash for campaign clustering",
        ),
    )
    op.create_index("ix_apk_samples_tlsh_hash", "apk_samples", ["tlsh_hash"])

    op.add_column(
        "apk_samples",
        sa.Column(
            "icon_phash",
            sa.String(64),
            nullable=True,
            comment="Perceptual hash of the app icon for brand impersonation detection",
        ),
    )

    op.add_column(
        "apk_samples",
        sa.Column(
            "analysis_results",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=True,
            comment=(
                "Androguard code features: class_names, permissions, api_calls. "
                "Populated by DeepAnalysisService; consumed by CampaignClusteringService."
            ),
        ),
    )


def downgrade() -> None:
    op.drop_index("ix_apk_samples_tlsh_hash", table_name="apk_samples")
    op.drop_column("apk_samples", "tlsh_hash")
    op.drop_column("apk_samples", "icon_phash")
    op.drop_column("apk_samples", "analysis_results")
