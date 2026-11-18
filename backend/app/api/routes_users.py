import uuid

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.db import get_db
from app.core.deps import client_ip, require_admin
from app.core.security import hash_password, validate_password_strength
from app.models import Role, User
from app.schemas.common import UserCreate, UserOut, UserUpdate
from app.services.audit import audit

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(db: Session = Depends(get_db), _: User = Depends(require_admin)):
    return db.scalars(select(User).order_by(User.created_at)).all()


@router.post("", response_model=UserOut, status_code=201)
def create_user(body: UserCreate, request: Request, db: Session = Depends(get_db), admin: User = Depends(require_admin)):
    if err := validate_password_strength(body.password):
        raise HTTPException(400, err)
    if db.scalar(select(User).where(User.email == body.email.lower())):
        raise HTTPException(409, "A user with this email already exists")
    user = User(email=body.email.lower(), full_name=body.full_name, password_hash=hash_password(body.password), role=Role(body.role))
    db.add(user)
    db.flush()
    audit(db, "user.created", admin, "user", user.id, {"email": user.email, "role": body.role}, client_ip(request))
    db.commit()
    return user


@router.patch("/{user_id}", response_model=UserOut)
def update_user(user_id: uuid.UUID, body: UserUpdate, request: Request, db: Session = Depends(get_db),
                admin: User = Depends(require_admin)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(404, "User not found")
    changes = body.model_dump(exclude_unset=True)
    demoting_last_admin = user.role == Role.admin and (
        (body.role and body.role != "admin") or body.is_active is False
    ) and db.scalar(select(func.count()).select_from(User).where(User.role == Role.admin, User.is_active)) <= 1
    if demoting_last_admin:
        raise HTTPException(400, "Cannot remove the last active admin")
    if body.password:
        if err := validate_password_strength(body.password):
            raise HTTPException(400, err)
        user.password_hash = hash_password(body.password)
        for s in user.sessions:
            s.revoked = True
    if body.full_name is not None:
        user.full_name = body.full_name
    if body.role:
        user.role = Role(body.role)
    if body.is_active is not None:
        user.is_active = body.is_active
        if not body.is_active:
            for s in user.sessions:
                s.revoked = True
    changes.pop("password", None)
    audit(db, "user.updated", admin, "user", user.id, changes, client_ip(request))
    db.commit()
    return user
