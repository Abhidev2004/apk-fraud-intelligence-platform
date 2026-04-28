"""
app/services/ml/__init__.py

ML services package.
Exports the campaign clustering service used by the Celery clustering task.
"""

from app.services.ml.clustering_service import CampaignClusteringService

__all__ = ["CampaignClusteringService"]
