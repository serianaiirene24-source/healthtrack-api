from datetime import datetime, timedelta

from fastapi import Depends, FastAPI, HTTPException, status, Body
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import SQLModel, Session, select

from auth import (
    create_access_token,
    decode_access_token,
    generate_2fa_secret,
    get_current_active_user,
    get_current_admin,
    get_current_doctor,
    get_current_user,
    hash_password,
    oauth2_scheme,
    verify_2fa_code,
    verify_password,
)
from database.session import engine, get_session
from models.patient import Patient
from models.blacklist import TokenBlacklist
from models.user import (
    User,
    UserCreate,
    UserResponse,
    UserUpdate,
)
SQLModel.metadata.create_all(engine)

app = FastAPI(
    title="HealthTrack API",
    version="1.0.0",
)


@app.get("/")
def root():
    return {"message": "Welcome to HealthTrack API"}


# ============================================================
# AUTHENTICATION ENDPOINTS
# ============================================================

@app.post("/register", response_model=UserResponse, status_code=201)
def register_user(
    user_data: UserCreate,
    session: Session = Depends(get_session),
):
    """
    Register a new user.
    """

    existing_username = session.exec(
        select(User).where(User.username == user_data.username)
    ).first()

    if existing_username:
        raise HTTPException(
            status_code=409,
            detail="Username already exists",
        )

    existing_email = session.exec(
        select(User).where(User.email == user_data.email)
    ).first()

    if existing_email:
        raise HTTPException(
            status_code=409,
            detail="Email already exists",
        )

    user = User(
        username=user_data.username,
        email=user_data.email,
        hashed_password=hash_password(user_data.password),
        full_name=user_data.full_name,
        role=user_data.role,
    )

    session.add(user)
    session.commit()
    session.refresh(user)

    return user


@app.post("/login")
def login_user(
    form_data: OAuth2PasswordRequestForm = Depends(),
    session: Session = Depends(get_session),
):
    """
    Login a user and return a JWT token.
    """

    user = session.exec(
        select(User).where(User.username == form_data.username)
    ).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    if not verify_password(
        form_data.password,
        user.hashed_password,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
        )

    access_token = create_access_token(
        {"sub": user.username}
    )

    user.last_login = datetime.utcnow()

    session.add(user)
    session.commit()

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }


@app.post("/logout")
def logout_user(
    token: str = Depends(oauth2_scheme),
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    blacklist_entry = TokenBlacklist(
        token=token,
        expires_at=datetime.utcnow() + timedelta(minutes=30),
    )

    session.add(blacklist_entry)
    session.commit()

    return {
        "message": "Successfully logged out"
    }


# ============================================================
# PROTECTED ENDPOINTS
# ============================================================

@app.get("/users/me", response_model=UserResponse)
def get_current_user_profile(
    current_user: User = Depends(get_current_active_user),
):
    """
    Get the current user's profile.
    """

    return current_user
    
@app.put("/users/me", response_model=UserResponse)
def update_current_user_profile(
    user_update: UserUpdate,
    current_user: User = Depends(get_current_active_user),
    session: Session = Depends(get_session),
):
    update_data = user_update.model_dump(exclude_unset=True)

    for key, value in update_data.items():
        setattr(current_user, key, value)

    current_user.updated_at = datetime.utcnow()

    session.add(current_user)
    session.commit()
    session.refresh(current_user)

    return current_user    
    
@app.get("/users", response_model=list[UserResponse])
def list_users(
    skip: int = 0,
    limit: int = 10,
    role: str | None = None,
    current_user: User = Depends(get_current_admin),
    session: Session = Depends(get_session),
):
    statement = select(User)

    if role:
        statement = statement.where(User.role == role)

    users = session.exec(
        statement.offset(skip).limit(limit)
    ).all()

    return users   
    
@app.post("/forgot-password")
def forgot_password(
    email: str = Body(...),
    session: Session = Depends(get_session),
):
    """
    Request a password reset.
    """

    user = session.exec(
        select(User).where(User.email == email)
    ).first()

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    reset_token = create_access_token(
        {"sub": user.username},
        timedelta(hours=1),
    )

    return {
        "message": "Password reset token generated",
        "reset_token": reset_token,
    }    
    
@app.post("/reset-password")
def reset_password(
    token: str = Body(...),
    new_password: str = Body(...),
    session: Session = Depends(get_session),
):
    """
    Reset password using a valid token.
    """

    username = decode_access_token(token)

    if username is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
        )

    user = session.exec(
        select(User).where(User.username == username)
    ).first()

    if user is None:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        )

    user.hashed_password = hash_password(new_password)
    user.updated_at = datetime.utcnow()

    session.add(user)
    session.commit()

    return {
        "message": "Password reset successful"
    }  

@app.get("/patients", response_model=list[Patient])
def list_patients(
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_doctor),
):
    patients = session.exec(
        select(Patient)
    ).all()

    return patients   

@app.get("/patients/{patient_id}", response_model=Patient)
def get_patient(
    patient_id: int,
    session: Session = Depends(get_session),
    current_user: User = Depends(get_current_user),
):
    patient = session.get(Patient, patient_id)

    if patient is None:
        raise HTTPException(
            status_code=404,
            detail="Patient not found",
        )

    if (
        current_user.role != "admin"
        and current_user.id != patient.user_id
        and current_user.id != patient.doctor_id
    ):
        raise HTTPException(
            status_code=403,
            detail="Access denied",
        )

    return patient   

@app.post("/users/enable-2fa")
def enable_2fa(
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    if current_user.two_factor_enabled:
        return {"message": "2FA is already enabled"}

    secret = generate_2fa_secret()
    current_user.two_factor_secret = secret

    session.add(current_user)
    session.commit()

    return {
        "message": "2FA secret generated",
        "secret": secret
    }


@app.post("/users/verify-2fa")
def verify_2fa(
    code: str,
    current_user: User = Depends(get_current_user),
    session: Session = Depends(get_session),
):
    if not current_user.two_factor_secret:
        raise HTTPException(
            status_code=400,
            detail="2FA has not been enabled",
        )

    if not verify_2fa_code(
        current_user.two_factor_secret,
        code,
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid verification code",
        )

    current_user.two_factor_enabled = True

    session.add(current_user)
    session.commit()

    return {
        "message": "2FA enabled successfully"
    }


@app.post("/login-2fa")
def login_with_2fa(
    username: str,
    password: str,
    code: str,
    session: Session = Depends(get_session),
):
    user = session.exec(
        select(User).where(User.username == username)
    ).first()

    if not user:
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
        )

    if not verify_password(
        password,
        user.hashed_password,
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid credentials",
        )

    if user.two_factor_enabled:
        if not verify_2fa_code(
            user.two_factor_secret,
            code,
        ):
            raise HTTPException(
                status_code=401,
                detail="Invalid 2FA code",
            )

    access_token = create_access_token(
        {"sub": user.username}
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
    }    