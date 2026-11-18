"""Severity and classification rules applied to every finding before it is stored."""
from app.models import Classification, Severity

LEVELS = ["informational", "low", "medium", "high", "critical"]
NEVER_CRITICAL_CATEGORIES = {"api", "headers", "cookies", "information"}


def downgrade(sev: str, steps: int = 1) -> str:
    return LEVELS[max(0, LEVELS.index(sev) - steps)]


def normalize(category: str, severity: str, confidence: float, classification: str) -> tuple[str, str]:
    """Return (severity, classification) after policy rules:
    * An API reference, header or cookie issue can never be critical.
    * Critical requires confidence >= 0.8; otherwise it becomes high.
    * Low-confidence (< 0.5) evidence drops one level and is an unverified indicator.
    * Informational classification always has informational severity.
    """
    sev = severity if severity in LEVELS else "medium"
    cls = classification
    if category in NEVER_CRITICAL_CATEGORIES and sev == "critical":
        sev = "high"
    if sev == "critical" and confidence < 0.8:
        sev = "high"
    if confidence < 0.5 and sev != "informational":
        sev = downgrade(sev)
        if cls == Classification.potential_exposure.value:
            cls = Classification.unverified_indicator.value
    if cls == Classification.informational.value:
        sev = "informational"
    return Severity(sev).value, Classification(cls).value


def confidence_label(c: float) -> str:
    return "High" if c >= 0.75 else "Medium" if c >= 0.5 else "Low"
