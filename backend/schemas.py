
import re
from datetime import date
from decimal import Decimal
from typing import Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    field_validator,
    model_validator,
)


# ==========================================
# FIXED SECURITY SETTINGS
# ==========================================

MIN_USERNAME_LENGTH = 6
MAX_USERNAME_LENGTH = 20

MIN_PASSWORD_LENGTH = 8
MAX_PASSWORD_LENGTH = 64

MAX_NAME_LENGTH = 50

REQUIRED_SECURITY_QUESTIONS = 3


# ==========================================
# REUSABLE VALIDATION FUNCTIONS
# ==========================================

def validate_name(value: str, field_name: str) -> str:

    if not value or not value.strip():
        raise ValueError(f"{field_name} is required.")

    if any(char.isdigit() for char in value):
        raise ValueError(
            f"Numbers are not allowed in {field_name}."
        )

    if any(
        not char.isalpha() and char != " "
        for char in value
    ):
        raise ValueError(
            f"Special characters are not allowed in {field_name}."
        )

    if "  " in value:
        raise ValueError("Double space is not allowed.")

    if value != value.strip():
        raise ValueError(
            f"{field_name} must not begin or end with a space."
        )

    if value.isupper():
        raise ValueError("Do not use all capital letters.")

    if re.search(r"(.)\1\1", value.casefold()):
        raise ValueError(
            "Three consecutive identical letters are not allowed."
        )

    for word in value.split(" "):

        if not word[0].isupper():
            raise ValueError(
                "First letter of your name must be capital."
            )

        if word[1:] != word[1:].lower():
            raise ValueError(
                "Only the first letter of each name word "
                "must be capital."
            )

    if not 2 <= len(value) <= MAX_NAME_LENGTH:
        raise ValueError(
            f"{field_name} must be 2–50 characters."
        )

    return value


def validate_address_name(
    value: str,
    field_name: str,
    min_length: int = 2,
    max_length: int = 50,
) -> str:

    if not min_length <= len(value) <= max_length:
        raise ValueError(
            f"{field_name} must be "
            f"{min_length}–{max_length} characters."
        )

    if any(
        not char.isalpha() and char != " "
        for char in value
    ):
        raise ValueError(
            f"{field_name} may contain letters and spaces only."
        )

    if "  " in value:
        raise ValueError("Double space is not allowed.")

    if value != value.strip():
        raise ValueError(
            f"{field_name} must not begin or end with a space."
        )

    if value != value.title():
        raise ValueError(
            f"{field_name} must be in Title Case."
        )

    return value


def calculate_age(birth_date: date) -> int:

    today = date.today()

    return (
        today.year
        - birth_date.year
        - (
            (today.month, today.day)
            < (birth_date.month, birth_date.day)
        )
    )


def get_password_strength(password: str) -> str:

    categories = sum([
        any(char.isupper() for char in password),
        any(char.islower() for char in password),
        any(char.isdigit() for char in password),
        any(
            not char.isalnum() and not char.isspace()
            for char in password
        ),
    ])

    if len(password) < MIN_PASSWORD_LENGTH:
        return "Weak"

    if categories < 3:
        return "Weak"

    if len(password) >= 12 and categories == 4:
        return "Strong"

    return "Medium"


# ==========================================
# SECURITY QUESTION ANSWER SCHEMA
# ==========================================

class SecurityAnswerSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    question_id: int
    answer: SecretStr

    @field_validator("question_id")
    @classmethod
    def validate_question_id(cls, value: int) -> int:

        if not 1 <= value <= 8:
            raise ValueError(
                "Please select a valid authentication question."
            )

        return value

    @field_validator("answer")
    @classmethod
    def validate_answer(cls, value: SecretStr) -> SecretStr:

        answer = value.get_secret_value()

        if not 2 <= len(answer) <= 50:
            raise ValueError(
                "Authentication answer must be 2–50 characters."
            )

        if any(
            not char.isalpha() and char != " "
            for char in answer
        ):
            raise ValueError(
                "Authentication answer may contain "
                "letters and spaces only."
            )

        if "  " in answer:
            raise ValueError("Double space is not allowed.")

        if answer != answer.strip():
            raise ValueError(
                "Authentication answer must not begin "
                "or end with a space."
            )

        return value


# ==========================================
# REGISTRATION SCHEMA
# ==========================================

class RegistrationSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    # Core personal information

    id_number: str

    first_name: str
    middle_name: str | None = None
    last_name: str
    name_extension: str | None = None

    birth_date: date

    # Address

    street: str
    barangay: str
    city: str
    province: str
    country: str
    zip_code: str

    # Account credentials

    email: EmailStr
    username: str
    password: SecretStr
    confirm_password: SecretStr

    # LifeQuest-specific fields
    # Completed during post-login onboarding

    primary_goal_category: Literal[
        "Academic",
        "Personal",
        "Financial",
        "Balanced",
    ] | None = None

    monthly_income: Decimal | None = None

    savings_goal: Decimal | None = None

    target_savings_date: date | None = None

    main_motivation: str | None = None

    # Authentication questions

    security_answers: list[SecurityAnswerSchema]

    # Privacy and CAPTCHA

    privacy_consent: bool = Field(strict=True)
    captcha_token: SecretStr


    # ======================================
    # ID NUMBER VALIDATION
    # ======================================

    @field_validator("id_number")
    @classmethod
    def validate_id_number(cls, value: str) -> str:

        if not re.fullmatch(r"[0-9]{4}-[0-9]{4}", value):
            raise ValueError(
                "ID Number must follow the format xxxx-xxxx."
            )

        return value


    # ======================================
    # NAME VALIDATION
    # ======================================

    @field_validator("first_name")
    @classmethod
    def validate_first_name(cls, value: str) -> str:

        return validate_name(value, "First Name")

    @field_validator("middle_name")
    @classmethod
    def validate_middle_name(
        cls,
        value: str | None,
    ) -> str | None:

        if value is None or value == "":
            return None

        return validate_name(value, "Middle Name")

    @field_validator("last_name")
    @classmethod
    def validate_last_name(cls, value: str) -> str:

        return validate_name(value, "Family Name")

    @field_validator("name_extension")
    @classmethod
    def validate_name_extension(
        cls,
        value: str | None,
    ) -> str | None:

        if value is None or value == "":
            return None

        if value in {"Jr.", "Sr."}:
            return value

        if (
            len(value) <= MAX_NAME_LENGTH
            and re.fullmatch(
                r"M{0,3}(CM|CD|D?C{0,3})"
                r"(XC|XL|L?X{0,3})(IX|IV|V?I{0,3})",
                value,
            )
        ):
            return value

        return validate_name(value, "Name Extension")


    # ======================================
    # BIRTHDATE VALIDATION
    # ======================================

    @field_validator("birth_date")
    @classmethod
    def validate_birth_date(cls, value: date) -> date:

        if value > date.today():
            raise ValueError(
                "Birthdate cannot be in the future."
            )

        if calculate_age(value) < 18:
            raise ValueError(
                "You must be at least 18 years old to register."
            )

        return value

    @property
    def age(self) -> int:

        return calculate_age(self.birth_date)


    # ======================================
    # ADDRESS VALIDATION
    # ======================================

    @field_validator("street")
    @classmethod
    def validate_street(cls, value: str) -> str:

        if not 3 <= len(value) <= 50:
            raise ValueError(
                "Purok / Street must be 3–50 characters."
            )

        if any(
            not char.isalnum() and char != " "
            for char in value
        ):
            raise ValueError(
                "Purok / Street may contain letters, "
                "numbers and spaces only."
            )

        if "  " in value:
            raise ValueError("Double space is not allowed.")

        if value != value.strip():
            raise ValueError(
                "Purok / Street must not begin "
                "or end with a space."
            )

        return value

    @field_validator("barangay")
    @classmethod
    def validate_barangay(cls, value: str) -> str:

        return validate_address_name(value, "Barangay")

    @field_validator("city")
    @classmethod
    def validate_city(cls, value: str) -> str:

        return validate_address_name(
            value,
            "Municipality / City",
        )

    @field_validator("province")
    @classmethod
    def validate_province(cls, value: str) -> str:

        return validate_address_name(value, "Province")

    @field_validator("country")
    @classmethod
    def validate_country(cls, value: str) -> str:

        return validate_address_name(
            value,
            "Country",
            min_length=1,
            max_length=100,
        )

    @field_validator("zip_code")
    @classmethod
    def validate_zip_code(cls, value: str) -> str:

        if not re.fullmatch(r"[0-9]{4}", value):
            raise ValueError(
                "ZIP Code must contain exactly 4 digits."
            )

        return value


    # ======================================
    # EMAIL VALIDATION
    # ======================================

    @field_validator("email", mode="before")
    @classmethod
    def validate_email_input(cls, value):

        if not isinstance(value, str) or not value:
            raise ValueError("Please enter a valid email address.")

        if any(char.isspace() for char in value):
            raise ValueError("Email must not contain spaces.")

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value.lower()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:

        value = value.lower()

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value


    # ======================================
    # USERNAME VALIDATION
    # ======================================

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:

        if not (
            MIN_USERNAME_LENGTH
            <= len(value)
            <= MAX_USERNAME_LENGTH
        ):
            raise ValueError(
                "Username must be 6–20 characters."
            )

        if not re.fullmatch(r"[A-Za-z0-9]+", value):
            raise ValueError(
                "Username may contain letters and numbers only."
            )

        if not re.match(r"[A-Za-z]", value):
            raise ValueError(
                "Username must start with a letter."
            )

        return value


    # ======================================
    # PASSWORD VALIDATION
    # ======================================

    @field_validator("password")
    @classmethod
    def validate_password(cls, value: SecretStr) -> SecretStr:

        password = value.get_secret_value()

        if not (
            MIN_PASSWORD_LENGTH
            <= len(password)
            <= MAX_PASSWORD_LENGTH
        ):
            raise ValueError(
                "Password must be 8–64 characters."
            )

        if get_password_strength(password) == "Weak":
            raise ValueError(
                "Password is too weak. Use at least three "
                "different character categories."
            )

        return value

    @field_validator("confirm_password")
    @classmethod
    def validate_confirm_password(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        if len(value.get_secret_value()) > MAX_PASSWORD_LENGTH:
            raise ValueError(
                "Re-enter Password must not exceed 64 characters."
            )

        return value


    # ======================================
    # LIFEQUEST FIELD VALIDATION
    # ======================================

    @field_validator("monthly_income")
    @classmethod
    def validate_monthly_income(
        cls,
        value: Decimal | None,
    ) -> Decimal | None:

        if value is None:
            return None

        if not value.is_finite() or value < 0:
            raise ValueError(
                "Monthly Income must be a non-negative amount."
            )

        if value.as_tuple().exponent < -2:
            raise ValueError(
                "Monthly Income may have up to two decimal places."
            )

        return value

    @field_validator("savings_goal")
    @classmethod
    def validate_savings_goal(cls, value: Decimal | None) -> Decimal | None:

        if value is None:
            return None

        if not value.is_finite() or not (
            0 < value <= Decimal("10000000")
        ):
            raise ValueError(
                "Savings Goal must be greater than zero "
                "and must not exceed 10,000,000."
            )

        if value.as_tuple().exponent < -2:
            raise ValueError(
                "Savings Goal may have up to two decimal places."
            )

        return value

    @field_validator("target_savings_date")
    @classmethod
    def validate_target_savings_date(
        cls,
        value: date | None,
    ) -> date | None:

        if value is None:
            return None

        if value <= date.today():
            raise ValueError(
                "Target Savings Date must be a future date."
            )

        return value

    @field_validator("main_motivation")
    @classmethod
    def validate_main_motivation(
        cls,
        value: str | None,
    ) -> str | None:

        if value is None or not value.strip():
            return None

        value = value.strip()

        if len(value) > 200:
            raise ValueError(
                "Main Motivation must not exceed 200 characters."
            )

        return value


    # ======================================
    # SECURITY QUESTIONS VALIDATION
    # ======================================

    @field_validator("security_answers")
    @classmethod
    def validate_security_answers(
        cls,
        value: list[SecurityAnswerSchema],
    ) -> list[SecurityAnswerSchema]:

        if len(value) != REQUIRED_SECURITY_QUESTIONS:
            raise ValueError(
                "You must answer exactly three "
                "authentication questions."
            )

        question_ids = [
            item.question_id for item in value
        ]

        if len(set(question_ids)) != REQUIRED_SECURITY_QUESTIONS:
            raise ValueError(
                "Please select three different "
                "authentication questions."
            )

        return value


    # ======================================
    # PRIVACY CONSENT AND CAPTCHA
    # ======================================

    @field_validator("privacy_consent")
    @classmethod
    def validate_privacy_consent(cls, value: bool) -> bool:

        if not value:
            raise ValueError(
                "You must agree to the Privacy Notice to register."
            )

        return value

    @field_validator("captcha_token")
    @classmethod
    def validate_captcha_token(cls, value: SecretStr) -> SecretStr:

        if not value.get_secret_value().strip():
            raise ValueError("Please complete the CAPTCHA.")

        return value


    # ======================================
    # CROSS-FIELD VALIDATION
    # ======================================

    @model_validator(mode="after")
    def validate_password_match(self):

        if (
            self.password.get_secret_value()
            != self.confirm_password.get_secret_value()
        ):
            raise ValueError("Passwords do not match.")

        return self


# ==========================================
# EMAIL OTP VERIFICATION SCHEMA
# ==========================================

class OTPVerificationSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    email: EmailStr
    otp: SecretStr

    @field_validator("email", mode="before")
    @classmethod
    def validate_email_input(cls, value):

        if not isinstance(value, str) or not value:
            raise ValueError(
                "Please enter a valid email address."
            )

        if any(char.isspace() for char in value):
            raise ValueError(
                "Email must not contain spaces."
            )

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value.lower()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:

        value = value.lower()

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value

    @field_validator("otp")
    @classmethod
    def validate_otp(cls, value: SecretStr) -> SecretStr:

        otp = value.get_secret_value()

        if not re.fullmatch(r"[0-9]{6}", otp):
            raise ValueError(
                "OTP must contain exactly 6 digits."
            )

        return value
    

# ==========================================
# OTP RESEND REQUEST SCHEMA
# ==========================================

class OTPResendSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    email: EmailStr

    @field_validator("email", mode="before")
    @classmethod
    def validate_email_input(cls, value):

        if not isinstance(value, str) or not value:
            raise ValueError(
                "Please enter a valid email address."
            )

        if any(char.isspace() for char in value):
            raise ValueError(
                "Email must not contain spaces."
            )

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value.lower()

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:

        value = value.lower()

        if len(value) > 100:
            raise ValueError(
                "Email must not exceed 100 characters."
            )

        return value
    

# ==========================================
# LOGIN REQUEST SCHEMA
# ==========================================

class LoginSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    username: str
    password: SecretStr

    # ======================================
    # LOGIN USERNAME VALIDATION
    # ======================================

    @field_validator("username")
    @classmethod
    def validate_username(cls, value: str) -> str:

        if not value or not value.strip():
            raise ValueError("Username is required.")

        if not (
            MIN_USERNAME_LENGTH
            <= len(value)
            <= MAX_USERNAME_LENGTH
        ):
            raise ValueError(
                "Username must be 6–20 characters."
            )

        if not re.fullmatch(r"[A-Za-z0-9]+", value):
            raise ValueError(
                "Username may contain letters and numbers only."
            )

        if not re.match(r"[A-Za-z]", value):
            raise ValueError(
                "Username must start with a letter."
            )

        return value

    # ======================================
    # LOGIN PASSWORD VALIDATION
    # ======================================

    @field_validator("password")
    @classmethod
    def validate_password(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        password = value.get_secret_value()

        if not password:
            raise ValueError("Password is required.")

        if not (
            MIN_PASSWORD_LENGTH
            <= len(password)
            <= MAX_PASSWORD_LENGTH
        ):
            raise ValueError(
                "Password must be 8–64 characters."
            )

        return value



# ==========================================
# LOGIN OTP VERIFICATION SCHEMA
# ==========================================

class LoginOTPVerificationSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    challenge_token: SecretStr
    otp: SecretStr

    # ======================================
    # VALIDATE LOGIN CHALLENGE TOKEN
    # ======================================

    @field_validator("challenge_token")
    @classmethod
    def validate_challenge_token(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        token = value.get_secret_value()

        if not token or not token.strip():

            raise ValueError(
                "Login challenge token is required."
            )

        if re.fullmatch(
            r"[A-Za-z0-9_-]{43}",
            token,
        ) is None:

            raise ValueError(
                "Invalid login challenge token."
            )

        return value

    # ======================================
    # VALIDATE LOGIN OTP
    # ======================================

    @field_validator("otp")
    @classmethod
    def validate_login_otp(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        otp = value.get_secret_value()

        if not otp or not otp.strip():

            raise ValueError(
                "Verification code is required."
            )

        if re.fullmatch(
            r"[0-9]{6}",
            otp,
        ) is None:

            raise ValueError(
                "Verification code must contain "
                "exactly 6 digits."
            )

        return value



# ==========================================
# LOGIN OTP RESEND SCHEMA
# ==========================================

class LoginOTPResendSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    challenge_token: SecretStr

    @field_validator("challenge_token")
    @classmethod
    def validate_challenge_token(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        token = value.get_secret_value()

        if re.fullmatch(
            r"[A-Za-z0-9_-]{43}",
            token,
        ) is None:

            raise ValueError(
                "Invalid login challenge token."
            )

        return value


# ==========================================
# PASSWORD RECOVERY REQUEST SCHEMA
# ==========================================

class ForgotPasswordSchema(OTPResendSchema):

    captcha_token: SecretStr

    @field_validator("captcha_token")
    @classmethod
    def validate_recovery_captcha(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        token = value.get_secret_value()

        if not token.strip() or len(token) > 4096:
            raise ValueError(
                "Please complete the CAPTCHA verification."
            )

        return value


# ==========================================
# CHANGE PASSWORD REQUEST SCHEMA
# ==========================================

class ChangePasswordRequestSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    current_password: SecretStr

    @field_validator("current_password")
    @classmethod
    def validate_current_password(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        password = value.get_secret_value()

        if not password:
            raise ValueError(
                "Current password is required."
            )

        if not 8 <= len(password) <= 64:
            raise ValueError(
                "Password must be 8–64 characters."
            )

        return value


# ==========================================
# RECOVERY CHALLENGE SCHEMA
# ==========================================

class RecoveryChallengeSchema(BaseModel):

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    challenge_token: SecretStr

    @field_validator("challenge_token")
    @classmethod
    def validate_recovery_token(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        token = value.get_secret_value()

        if re.fullmatch(
            r"[A-Za-z0-9_-]{43}",
            token,
        ) is None:
            raise ValueError(
                "Invalid password recovery token."
            )

        return value


# ==========================================
# RECOVERY OTP VERIFICATION SCHEMA
# ==========================================

class RecoveryOTPVerificationSchema(
    RecoveryChallengeSchema
):

    otp: SecretStr

    @field_validator("otp")
    @classmethod
    def validate_recovery_otp(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        if re.fullmatch(
            r"[0-9]{6}",
            value.get_secret_value(),
        ) is None:
            raise ValueError(
                "Verification code must contain exactly 6 digits."
            )

        return value


# ==========================================
# RECOVERY OTP RESEND SCHEMA
# ==========================================

class RecoveryOTPResendSchema(
    RecoveryChallengeSchema
):
    pass


# ==========================================
# RECOVERY SECURITY ANSWERS SCHEMA
# ==========================================

class RecoveryAnswersSchema(
    RecoveryChallengeSchema
):

    security_answers: list[SecurityAnswerSchema] = Field(
        min_length=REQUIRED_SECURITY_QUESTIONS,
        max_length=REQUIRED_SECURITY_QUESTIONS,
    )

    @field_validator("security_answers")
    @classmethod
    def validate_recovery_answers(
        cls,
        value: list[SecurityAnswerSchema],
    ) -> list[SecurityAnswerSchema]:

        question_ids = {
            item.question_id
            for item in value
        }

        if len(question_ids) != REQUIRED_SECURITY_QUESTIONS:
            raise ValueError(
                "Please answer three different "
                "authentication questions."
            )

        return value


# ==========================================
# PASSWORD RECOVERY COMPLETION SCHEMA
# ==========================================

class PasswordRecoveryCompletionSchema(
    RecoveryChallengeSchema
):

    new_password: SecretStr
    confirm_password: SecretStr

    @field_validator("new_password")
    @classmethod
    def validate_new_password(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        password = value.get_secret_value()

        if not (
            MIN_PASSWORD_LENGTH
            <= len(password)
            <= MAX_PASSWORD_LENGTH
        ):
            raise ValueError(
                "Password must be 8–64 characters."
            )

        if get_password_strength(password) == "Weak":
            raise ValueError(
                "Password is too weak. Use at least three "
                "different character categories."
            )

        return value

    @field_validator("confirm_password")
    @classmethod
    def validate_recovery_confirmation(
        cls,
        value: SecretStr,
    ) -> SecretStr:

        if len(value.get_secret_value()) > MAX_PASSWORD_LENGTH:
            raise ValueError(
                "Re-enter Password must not exceed 64 characters."
            )

        return value

    @model_validator(mode="after")
    def validate_new_password_match(self):

        if (
            self.new_password.get_secret_value()
            != self.confirm_password.get_secret_value()
        ):
            raise ValueError(
                "Passwords do not match."
            )

        return self