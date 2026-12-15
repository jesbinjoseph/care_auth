import datetime

from pydantic import UUID4, BaseModel, Field

from care_auth.models import SSOIdentity


class StartRequest(BaseModel):
    provider: str = Field(min_length=1, max_length=50)
    # Where to land after sign-in: a URL on SSO_FRONTEND_URL, as care_fe's
    # ?redirect= carries it. Anything else is dropped.
    redirect: str | None = Field(default=None, max_length=2048)


class ExchangeRequest(BaseModel):
    ticket: str = Field(min_length=1, max_length=128)


class ProviderRead(BaseModel):
    slug: str
    name: str


class SSOIdentityRead(BaseModel):
    id: UUID4
    provider: str
    provider_name: str
    linked_by: str
    created_date: datetime.datetime
    last_used_at: datetime.datetime | None

    @classmethod
    def serialize(cls, obj: SSOIdentity, provider_names: dict[str, str]) -> dict:
        return cls(
            id=obj.external_id,
            provider=obj.provider,
            provider_name=provider_names.get(obj.provider, obj.provider),
            linked_by=obj.linked_by,
            created_date=obj.created_date,
            last_used_at=obj.last_used_at,
        ).model_dump(mode="json")
