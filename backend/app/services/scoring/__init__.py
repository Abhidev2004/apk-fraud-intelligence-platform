"""
app/services/scoring/__init__.py

Risk scoring package.
Exports the canonical RiskScoringEngine used by the analysis pipeline.
"""

from app.services.scoring.risk_engine import RiskScoringEngine, SCORING_WEIGHTS

__all__ = ["RiskScoringEngine", "SCORING_WEIGHTS"]
