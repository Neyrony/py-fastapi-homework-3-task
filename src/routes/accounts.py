from datetime import datetime, timezone
from typing import cast

from fastapi import APIRouter, Depends, status, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from jose import JWTError
from sqlalchemy import select, delete
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session, joinedload

from config import get_jwt_auth_manager, get_settings, BaseAppSettings
from config.dependencies import JWTManager, Settings, SettingsDep
from crud.accounts import (
    find_user_by_email,
    create_user,
    activate_user,
    change_user_password,
    find_user_by_id,
)
from crud.activate_tokens import (
    find_activate_token_by_user_email,
    delete_activate_token,
)
from crud.refresh_tokens import create_refresh_token, get_token_by_name
from crud.reset_tokens import (
    create_reset_token,
    get_reset_token_by_user,
    delete_reset_token,
)
from database import (
    UserModel,
    UserGroupModel,
    UserGroupEnum,
    ActivationTokenModel,
    PasswordResetTokenModel,
    RefreshTokenModel,
    SessionDep,
)
from exceptions import BaseSecurityError
from schemas.accounts import (
    UserRead,
    UserRegister,
    UserActivateAccount,
    MessageResponse,
    UserBase,
    UserResetPassword,
    UserLogin,
    Token,
    AccessToken,
    RefreshToken,
)
from security.interfaces import JWTAuthManagerInterface

router = APIRouter()


@router.post(
    "/register/",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    responses={
        409: {
            "description": "A user with this email already exists.",
        },
        500: {"description": "An error occurred during user creation."},
    },
)
async def register(db: SessionDep, user_data: UserRegister):
    if await find_user_by_email(db=db, email=user_data.email) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"A user with this email {user_data.email} already exists.",
        )

    try:
        return await create_user(db=db, user_data_dict=user_data)
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during user creation.",
        )


@router.post(
    "/activate/",
    response_model=MessageResponse,
    responses={
        400: {
            "description": "Bad Request - Invalid email, account already active, or invalid/expired token."
        }
    },
)
async def activate(db: SessionDep, user_data: UserActivateAccount):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User with this email does not exist.",
        )

    if user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User account is already active.",
        )

    token = await find_activate_token_by_user_email(
        db=db, user_email=user_data.email, token=user_data.token
    )

    if token is None or token.expires_at < datetime.now(timezone.utc):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired activation token.",
        )

    try:
        activate_user(user=user)
        await delete_activate_token(db=db, token=token)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred during account activation.",
        )

    return {"message": "User account activated successfully."}


@router.post("/password-reset/request/", response_model=MessageResponse)
async def password_reset_request(db: SessionDep, user_data: UserBase):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is not None and user.is_active:
        await create_reset_token(db=db, user=user)

    return {
        "message": "If you are registered, you will receive an email with instructions."
    }


@router.post(
    "/reset-password/complete/",
    response_model=MessageResponse,
    responses={
        400: {"description": "Invalid email or token."},
        500: {"description": "An error occurred while resetting the password."},
    },
)
async def password_reset_complete(db: SessionDep, user_data: UserResetPassword):
    user = await find_user_by_email(db=db, email=user_data.email)

    token_or_email_exc = HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail="Invalid email or token.",
    )

    if user is None or not user.is_active:
        raise token_or_email_exc

    token = await get_reset_token_by_user(db=db, user=user)

    if (
        token is None
        or token.token != user_data.token
        or token.expires_at < datetime.now(timezone.utc)
    ):
        raise token_or_email_exc

    try:
        change_user_password(new_password=user_data.password, user=user)
        await delete_reset_token(db=db, user=user)
        await db.commit()
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while resetting the password.",
        )

    return {"message": "Password reset successfully."}


@router.post(
    "/login/",
    response_model=Token,
    responses={
        401: {"description": "Invalid email or password."},
        403: {"description": "User account is not activated."},
        500: {"description": "An error occurred while processing the request."},
    },
)
async def login(
    db: SessionDep, user_data: UserLogin, jwt_manager: JWTManager, settings: SettingsDep
):
    user = await find_user_by_email(db=db, email=user_data.email)

    if user is None or not user.verify_password(user_data.password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="User account is not activated.",
        )

    access_token = jwt_manager.create_access_token({"user_id": user.id})
    refresh_token = jwt_manager.create_refresh_token({"user_id": user.id})

    try:
        await create_refresh_token(
            db=db, user=user, token=refresh_token, settings=settings
        )
    except SQLAlchemyError:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An error occurred while processing the request.",
        )

    return Token(access_token=access_token, refresh_token=refresh_token)


@router.post(
    "/refresh/",
    response_model=AccessToken,
    responses={
        400: {"description": "Token has expired or was trapmed with"},
        401: {"description": "Refresh token not found."},
        404: {"description": "User not found."},
    },
)
async def refresh_token(
    db: SessionDep, token_data: RefreshToken, jwt_manager: JWTManager
):
    try:
        data = jwt_manager.decode_refresh_token(token_data.refresh_token)
    except BaseSecurityError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        )

    token = await get_token_by_name(db=db, token=token_data.refresh_token)

    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Refresh token not found."
        )
    elif (
        data["user_id"] != token.user_id
        or await find_user_by_id(db=db, user_id=data["user_id"]) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found.",
        )

    return {
        "access_token": jwt_manager.create_access_token({"user_id": data["user_id"]})
    }
