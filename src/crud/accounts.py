from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from crud.roles import get_role_by_name
from database import UserModel, UserGroupEnum, ActivationTokenModel
from schemas.accounts import UserRegister


async def find_user_by_email(db: AsyncSession, email: str) -> UserModel | None:
    return await db.scalar(select(UserModel).where(UserModel.email == email))


async def create_user(db: AsyncSession, user_data: UserRegister):
    user_data = user_data.model_dump()
    user = UserModel(
        email=user_data["email"],
        password=user_data["password"],
        group=await get_role_by_name(db=db, role_name=UserGroupEnum.USER),
    )

    token = ActivationTokenModel(user=user)

    db.add_all([user, token])
    await db.commit()
    await db.refresh(user)
    return user


def activate_user(user: UserModel) -> UserModel:
    user.is_active = True

    return user
