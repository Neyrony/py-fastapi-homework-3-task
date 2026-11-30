from pydantic import BaseModel, EmailStr, field_validator, ConfigDict

from database import accounts_validators


class ValidatePasswordMixin:

    @field_validator("password", mode="after")
    @classmethod
    def validate_password(cls, value: str) -> str:
        return accounts_validators.validate_password_strength(value)


class UserBase(BaseModel):
    email: EmailStr

    @field_validator("email", mode="after")
    @classmethod
    def validate_email(cls, value: EmailStr) -> EmailStr:
        return accounts_validators.validate_email(value)


class UserRegister(ValidatePasswordMixin, UserBase):
    password: str


class UserLogin(UserBase):
    password: str


class Token(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"


class RefreshToken(BaseModel):
    refresh_token: str


class AccessToken(BaseModel):
    access_token: str


class UserActivateAccount(UserBase):
    token: str


class UserRead(UserBase):
    id: int

    model_config = ConfigDict(from_attributes=True)


class MessageResponse(BaseModel):
    message: str


class UserResetPassword(ValidatePasswordMixin, UserBase):
    password: str
    token: str
