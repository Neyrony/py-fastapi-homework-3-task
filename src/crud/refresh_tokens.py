from sqlalchemy.ext.asyncio import AsyncSession

from config import settings
from database import UserModel, RefreshTokenModel


async def create_refresh_token(
    db: AsyncSession, user: UserModel, token: str
) -> RefreshTokenModel:
    token = RefreshTokenModel.create(
        token=token, user_id=user.id, days_valid=settings.LOGIN_TIME_DAYS
    )

    db.add(token)
    await db.commit()
    await db.refresh(token)

    return token
