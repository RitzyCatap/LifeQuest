from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
)

from database import normalize_ip_address


class AdminActionSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    reason: str = Field(
        min_length=1,
        max_length=255,
    )

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value):

        value = value.replace("\x00", "").strip()

        if not value:
            raise ValueError(
                "A reason is required."
            )

        return value


class AdminUnblockIPSchema(AdminActionSchema):

    ip_address: str

    @field_validator("ip_address")
    @classmethod
    def validate_ip(cls, value):

        try:
            return normalize_ip_address(value)

        except (ValueError, TypeError):
            raise ValueError(
                "Please enter a valid IP address."
            )


class AdminResolveFlagSchema(AdminActionSchema):

    flag_id: int = Field(gt=0)