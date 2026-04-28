"""
models/__init__.py — Re-export all ORM models.

Importing from this package ensures every model class is registered with
Base.metadata before Alembic or init_db() calls create_all / autogenerate.

Import order matters: Campaign before APKSample (FK dependency).
"""
from app.models.base import Base, TimestampMixin, UUIDPKMixin
from app.models.campaign import Campaign
from app.models.apk_sample import APKSample
from app.models.certificate import APKCertificate, Certificate
from app.models.url import ExtractedURL
from app.models.risk_factor import RiskFactor
from app.models.alert import Alert
from app.models.golden_master import GoldenMaster

__all__ = [
    "Base",
    "TimestampMixin",
    "UUIDPKMixin",
    # Core entities
    "Campaign",
    "APKSample",
    "Certificate",
    "APKCertificate",
    "ExtractedURL",
    "RiskFactor",
    "Alert",
    "GoldenMaster",
]
