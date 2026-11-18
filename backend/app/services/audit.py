from sqlalchemy.orm import Session

from app.models import AuditLog, User


def audit(db: Session, action: str, user: User | None = None, entity_type: str | None = None,
          entity_id=None, details: dict | None = None, ip: str | None = None) -> None:
    """Record an audit event. Never put secret values or full evidence in `details`."""
    db.add(AuditLog(
        user_id=user.id if user else None,
        user_email=user.email if user else None,
        action=action,
        entity_type=entity_type,
        entity_id=str(entity_id) if entity_id else None,
        details=details or {},
        ip_address=ip,
    ))
