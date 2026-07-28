from datetime import datetime
from typing import Optional

from sqlmodel import SQLModel, Field


class TokenBlacklist(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)

    token: str = Field(unique=True)

    invalidated_at: datetime = Field(
        default_factory=datetime.utcnow
    )

    expires_at: datetime