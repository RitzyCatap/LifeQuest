
import unittest

from copy import deepcopy
from datetime import date, timedelta
from decimal import Decimal

from pydantic import ValidationError

from schemas import (
    RegistrationSchema,
    calculate_age,
    get_password_strength,
)


# ==========================================
# SAMPLE VALID REGISTRATION DATA
# ==========================================

VALID_DATA = {
    "id_number": "2026-0001",

    "first_name": "Juan",
    "middle_name": "Santos",
    "last_name": "Dela Cruz",
    "name_extension": None,

    "birth_date": "2000-01-15",

    "street": "Purok 1",
    "barangay": "San Jose",
    "city": "Butuan City",
    "province": "Agusan Del Norte",
    "country": "Philippines",
    "zip_code": "8600",

    "email": "Juan@example.com",
    "username": "Juan2026",
    "password": "LifeQuest123!",
    "confirm_password": "LifeQuest123!",

    "primary_goal_category": "Financial",
    "monthly_income": "25000.00",
    "savings_goal": "50000.00",

    "target_savings_date": (
        date.today() + timedelta(days=365)
    ).isoformat(),

    "main_motivation": "Build financial stability",

    "security_answers": [
        {
            "question_id": 1,
            "answer": "Bantay",
        },
        {
            "question_id": 2,
            "answer": "Pedro",
        },
        {
            "question_id": 3,
            "answer": "Maria",
        },
    ],

    "privacy_consent": True,

    # Placeholder for schema testing only.
    "captcha_token": "test-captcha-token",
}


# ==========================================
# REGISTRATION VALIDATION TESTS
# ==========================================

class TestRegistrationSchema(unittest.TestCase):

    def setUp(self):
        self.data = deepcopy(VALID_DATA)

    def assert_invalid(
        self,
        field,
        value,
        expected_message=None,
    ):
        data = deepcopy(self.data)
        data[field] = value

        with self.assertRaises(ValidationError) as context:
            RegistrationSchema(**data)

        if expected_message:
            self.assertIn(
                expected_message,
                str(context.exception),
            )


    # ======================================
    # VALID REGISTRATION
    # ======================================

    def test_valid_registration(self):
        registration = RegistrationSchema(**self.data)

        self.assertEqual(
            registration.id_number,
            "2026-0001",
        )

        self.assertEqual(
            registration.email,
            "juan@example.com",
        )

        self.assertEqual(
            registration.monthly_income,
            Decimal("25000.00"),
        )

        self.assertGreaterEqual(registration.age, 18)


    def test_optional_fields(self):
        self.data["middle_name"] = None
        self.data["name_extension"] = None
        self.data["monthly_income"] = None
        self.data["main_motivation"] = None

        registration = RegistrationSchema(**self.data)

        self.assertIsNone(registration.middle_name)
        self.assertIsNone(registration.monthly_income)


    # ======================================
    # ID NUMBER TESTS
    # ======================================

    def test_invalid_id_number(self):
        for value in [
            "2026-001",
            "20260001",
            "ABCD-1234",
            "2026-00001",
        ]:
            with self.subTest(value=value):
                self.assert_invalid(
                    "id_number",
                    value,
                    "ID Number must follow the format xxxx-xxxx.",
                )


    # ======================================
    # NAME TESTS
    # ======================================

    def test_lowercase_name(self):
        self.assert_invalid(
            "first_name",
            "juan",
            "First letter of your name must be capital.",
        )

    def test_uppercase_name(self):
        self.assert_invalid(
            "first_name",
            "JUAN",
            "Do not use all capital letters.",
        )

    def test_name_with_numbers(self):
        self.assert_invalid(
            "first_name",
            "Ju4n",
            "Numbers are not allowed in First Name.",
        )

    def test_name_with_special_characters(self):
        self.assert_invalid(
            "first_name",
            "Juan!",
            "Special characters are not allowed in First Name.",
        )

    def test_name_with_double_spaces(self):
        self.assert_invalid(
            "first_name",
            "Juan  Carlo",
            "Double space is not allowed.",
        )

    def test_repeated_letters(self):
        for value in ["Juaaan", "JuAaan"]:
            with self.subTest(value=value):
                self.assert_invalid(
                    "first_name",
                    value,
                    "Three consecutive identical letters "
                    "are not allowed.",
                )

    def test_name_length(self):
        self.assert_invalid("first_name", "J")
        self.assert_invalid(
            "first_name",
            "J" + "an" * 25,
        )

    def test_invalid_optional_middle_name(self):
        self.assert_invalid("middle_name", "S4ntos")

    def test_valid_name_extensions(self):
        for value in [
            "Jr.",
            "Sr.",
            "I",
            "II",
            "III",
            "IV",
            "IX",
            "X",
        ]:
            with self.subTest(value=value):
                data = deepcopy(self.data)
                data["name_extension"] = value

                registration = RegistrationSchema(**data)

                self.assertEqual(
                    registration.name_extension,
                    value,
                )


    # ======================================
    # BIRTHDATE AND AGE TESTS
    # ======================================

    def test_future_birthdate(self):
        future_date = date.today() + timedelta(days=1)

        self.assert_invalid(
            "birth_date",
            future_date.isoformat(),
            "Birthdate cannot be in the future.",
        )

    def test_underage_registration(self):
        underage_date = date.today() - timedelta(days=3650)

        self.assert_invalid(
            "birth_date",
            underage_date.isoformat(),
            "You must be at least 18 years old to register.",
        )

    def test_age_calculation(self):
        birth_date = date(2000, 1, 1)

        expected_age = date.today().year - 2000

        self.assertEqual(
            calculate_age(birth_date),
            expected_age,
        )


    # ======================================
    # ADDRESS TESTS
    # ======================================

    def test_invalid_street(self):
        for value in ["P", "Purok  1", "Purok #1"]:
            with self.subTest(value=value):
                self.assert_invalid("street", value)

    def test_invalid_address_names(self):
        for field in [
            "barangay",
            "city",
            "province",
            "country",
        ]:
            for value in [
                "san jose",
                "San  Jose",
                "San Jose1",
                "San Jose!",
            ]:
                with self.subTest(
                    field=field,
                    value=value,
                ):
                    self.assert_invalid(field, value)

    def test_invalid_zip_code(self):
        for value in ["860", "86000", "ABCD"]:
            with self.subTest(value=value):
                self.assert_invalid("zip_code", value)


    # ======================================
    # EMAIL TESTS
    # ======================================

    def test_invalid_email(self):
        for value in [
            "juan@",
            "juanexample.com",
            "juan @example.com",
            "juan@example",
        ]:
            with self.subTest(value=value):
                self.assert_invalid("email", value)

    def test_email_length(self):
        self.assert_invalid(
            "email",
            "a" * 90 + "@example.com",
            "Email must not exceed 100 characters.",
        )


    # ======================================
    # USERNAME TESTS
    # ======================================

    def test_invalid_username(self):
        for value in [
            "Juan1",
            "1Juan2026",
            "Juan_2026",
            "Juan 2026",
            "A" * 21,
        ]:
            with self.subTest(value=value):
                self.assert_invalid("username", value)


    # ======================================
    # PASSWORD TESTS
    # ======================================

    def test_short_password(self):
        self.assert_invalid(
            "password",
            "Ab1!",
            "Password must be 8–64 characters.",
        )

    def test_long_password(self):
        self.assert_invalid(
            "password",
            "Aa1!" * 17,
            "Password must be 8–64 characters.",
        )

    def test_weak_password(self):
        self.assert_invalid(
            "password",
            "password",
            "Password is too weak.",
        )

    def test_password_mismatch(self):
        self.assert_invalid(
            "confirm_password",
            "Different123!",
            "Passwords do not match.",
        )

    def test_password_strength(self):
        self.assertEqual(
            get_password_strength("password"),
            "Weak",
        )

        self.assertEqual(
            get_password_strength("Password1"),
            "Medium",
        )

        self.assertEqual(
            get_password_strength("LifeQuest123!"),
            "Strong",
        )


    # ======================================
    # LIFEQUEST FIELD TESTS
    # ======================================

    def test_invalid_goal_category(self):
        self.assert_invalid(
            "primary_goal_category",
            "Unknown",
        )

    def test_invalid_monthly_income(self):
        for value in ["-1000", "100.123", "abc"]:
            with self.subTest(value=value):
                self.assert_invalid(
                    "monthly_income",
                    value,
                )

    def test_invalid_savings_goal(self):
        for value in [
            "0",
            "-100",
            "10000001",
            "500.123",
        ]:
            with self.subTest(value=value):
                self.assert_invalid(
                    "savings_goal",
                    value,
                )

    def test_invalid_target_savings_date(self):
        self.assert_invalid(
            "target_savings_date",
            date.today().isoformat(),
            "Target Savings Date must be a future date.",
        )

    def test_motivation_length(self):
        self.assert_invalid(
            "main_motivation",
            "A" * 201,
        )


    # ======================================
    # AUTHENTICATION QUESTION TESTS
    # ======================================

    def test_insufficient_questions(self):
        self.assert_invalid(
            "security_answers",
            self.data["security_answers"][:2],
        )

    def test_duplicate_questions(self):
        answers = deepcopy(
            self.data["security_answers"]
        )

        answers[1]["question_id"] = 1

        self.assert_invalid(
            "security_answers",
            answers,
            "Please select three different "
            "authentication questions.",
        )

    def test_invalid_question_id(self):
        answers = deepcopy(
            self.data["security_answers"]
        )

        answers[0]["question_id"] = 9

        self.assert_invalid(
            "security_answers",
            answers,
        )

    def test_invalid_security_answer(self):
        for value in [
            "",
            "A",
            "Bantay123",
            "Bantay!",
            "My  Pet",
            "A" * 51,
        ]:
            with self.subTest(value=value):
                answers = deepcopy(
                    self.data["security_answers"]
                )

                answers[0]["answer"] = value

                self.assert_invalid(
                    "security_answers",
                    answers,
                )


    # ======================================
    # PRIVACY AND CAPTCHA TESTS
    # ======================================

    def test_privacy_consent_required(self):
        self.assert_invalid(
            "privacy_consent",
            False,
            "You must agree to the Privacy Notice to register.",
        )

    def test_empty_captcha(self):
        self.assert_invalid(
            "captcha_token",
            "",
            "Please complete the CAPTCHA.",
        )


    # ======================================
    # UNEXPECTED FIELD TESTS
    # ======================================

    def test_admin_privilege_injection(self):
        self.assert_invalid("is_admin", True)

    def test_verification_bypass(self):
        self.assert_invalid("is_verified", True)

    def test_missing_required_field(self):
        del self.data["first_name"]

        with self.assertRaises(ValidationError):
            RegistrationSchema(**self.data)


# ==========================================
# RUN ALL TESTS
# ==========================================

if __name__ == "__main__":
    unittest.main(verbosity=2)
