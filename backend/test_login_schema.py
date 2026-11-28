import unittest

from pydantic import ValidationError, SecretStr

from schemas import LoginSchema


# ==========================================
# LOGIN SCHEMA VALIDATION TESTS
# ==========================================

class TestLoginSchema(unittest.TestCase):

    def setUp(self):

        self.valid_data = {
            "username": "Juan2026",
            "password": "LifeQuest123!",
        }

    # ==========================================
    # TEST HELPER
    # ==========================================

    def assert_invalid(self, field, value, message=None):

        data = self.valid_data.copy()
        data[field] = value

        with self.assertRaises(ValidationError) as context:
            LoginSchema(**data)

        if message is not None:
            self.assertIn(
                message,
                str(context.exception),
            )

    # ==========================================
    # 1. VALID LOGIN CREDENTIALS
    # ==========================================

    def test_valid_login(self):

        login = LoginSchema(**self.valid_data)

        self.assertEqual(
            login.username,
            self.valid_data["username"],
        )

        self.assertEqual(
            login.password.get_secret_value(),
            self.valid_data["password"],
        )

    # ==========================================
    # 2. MISSING USERNAME
    # ==========================================

    def test_missing_username(self):

        data = self.valid_data.copy()
        del data["username"]

        with self.assertRaises(ValidationError):
            LoginSchema(**data)

    # ==========================================
    # 3. EMPTY USERNAME
    # ==========================================

    def test_empty_username(self):

        self.assert_invalid(
            "username",
            "",
            "Username is required.",
        )

    # ==========================================
    # 4. WHITESPACE-ONLY USERNAME
    # ==========================================

    def test_whitespace_username(self):

        self.assert_invalid(
            "username",
            "      ",
            "Username is required.",
        )

    # ==========================================
    # 5. USERNAME BELOW MINIMUM LENGTH
    # ==========================================

    def test_username_too_short(self):

        self.assert_invalid(
            "username",
            "Juan1",
            "Username must be 6–20 characters.",
        )

    # ==========================================
    # 6. USERNAME ABOVE MAXIMUM LENGTH
    # ==========================================

    def test_username_too_long(self):

        self.assert_invalid(
            "username",
            "A" * 21,
            "Username must be 6–20 characters.",
        )

    # ==========================================
    # 7. MINIMUM USERNAME LENGTH
    # ==========================================

    def test_minimum_username_length(self):

        data = self.valid_data.copy()
        data["username"] = "Juan12"

        login = LoginSchema(**data)

        self.assertEqual(len(login.username), 6)

    # ==========================================
    # 8. MAXIMUM USERNAME LENGTH
    # ==========================================

    def test_maximum_username_length(self):

        data = self.valid_data.copy()
        data["username"] = "A" * 20

        login = LoginSchema(**data)

        self.assertEqual(len(login.username), 20)

    # ==========================================
    # 9. USERNAME WITH SPECIAL CHARACTERS
    # ==========================================

    def test_username_special_characters(self):

        self.assert_invalid(
            "username",
            "Juan_2026",
            "Username may contain letters and numbers only.",
        )

    # ==========================================
    # 10. USERNAME WITH SPACES
    # ==========================================

    def test_username_with_spaces(self):

        self.assert_invalid(
            "username",
            "Juan 2026",
            "Username may contain letters and numbers only.",
        )

    # ==========================================
    # 11. USERNAME STARTING WITH NUMBER
    # ==========================================

    def test_username_starts_with_number(self):

        self.assert_invalid(
            "username",
            "2026Juan",
            "Username must start with a letter.",
        )

    # ==========================================
    # 12. NON-ASCII USERNAME
    # ==========================================

    def test_non_ascii_username(self):

        self.assert_invalid(
            "username",
            "Juán2026",
            "Username may contain letters and numbers only.",
        )

    # ==========================================
    # 13. USERNAME CASE PRESERVATION
    # ==========================================

    def test_username_case_preserved(self):

        data = self.valid_data.copy()
        data["username"] = "JUAN2026"

        login = LoginSchema(**data)

        self.assertEqual(
            login.username,
            "JUAN2026",
        )

    # ==========================================
    # 14. NON-STRING USERNAME
    # ==========================================

    def test_non_string_username(self):

        self.assert_invalid(
            "username",
            123456,
        )

    # ==========================================
    # 15. MISSING PASSWORD
    # ==========================================

    def test_missing_password(self):

        data = self.valid_data.copy()
        del data["password"]

        with self.assertRaises(ValidationError):
            LoginSchema(**data)

    # ==========================================
    # 16. EMPTY PASSWORD
    # ==========================================

    def test_empty_password(self):

        self.assert_invalid(
            "password",
            "",
            "Password is required.",
        )

    # ==========================================
    # 17. PASSWORD BELOW MINIMUM LENGTH
    # ==========================================

    def test_password_too_short(self):

        self.assert_invalid(
            "password",
            "Abc123!",
            "Password must be 8–64 characters.",
        )

    # ==========================================
    # 18. PASSWORD ABOVE MAXIMUM LENGTH
    # ==========================================

    def test_password_too_long(self):

        self.assert_invalid(
            "password",
            "A" * 65,
            "Password must be 8–64 characters.",
        )

    # ==========================================
    # 19. MINIMUM PASSWORD LENGTH
    # ==========================================

    def test_minimum_password_length(self):

        data = self.valid_data.copy()
        data["password"] = "Abcd123!"

        login = LoginSchema(**data)

        self.assertEqual(
            len(login.password.get_secret_value()),
            8,
        )

    # ==========================================
    # 20. MAXIMUM PASSWORD LENGTH
    # ==========================================

    def test_maximum_password_length(self):

        data = self.valid_data.copy()
        data["password"] = "A" * 64

        login = LoginSchema(**data)

        self.assertEqual(
            len(login.password.get_secret_value()),
            64,
        )

    # ==========================================
    # 21. NO PASSWORD STRENGTH CHECK DURING LOGIN
    # ==========================================

    def test_password_strength_not_enforced(self):

        data = self.valid_data.copy()
        data["password"] = "abcdefgh"

        login = LoginSchema(**data)

        self.assertEqual(
            login.password.get_secret_value(),
            "abcdefgh",
        )

    # ==========================================
    # 22. PASSWORD WHITESPACE PRESERVATION
    # ==========================================

    def test_password_whitespace_preserved(self):

        data = self.valid_data.copy()
        data["password"] = " Abcd123! "

        login = LoginSchema(**data)

        self.assertEqual(
            login.password.get_secret_value(),
            " Abcd123! ",
        )

    # ==========================================
    # 23. PASSWORD CASE PRESERVATION
    # ==========================================

    def test_password_case_preserved(self):

        data = self.valid_data.copy()
        data["password"] = "AbCdEf123!"

        login = LoginSchema(**data)

        self.assertEqual(
            login.password.get_secret_value(),
            "AbCdEf123!",
        )

    # ==========================================
    # 24. NON-STRING PASSWORD
    # ==========================================

    def test_non_string_password(self):

        self.assert_invalid(
            "password",
            12345678,
        )

    # ==========================================
    # 25. NULL PASSWORD
    # ==========================================

    def test_null_password(self):

        self.assert_invalid(
            "password",
            None,
        )

    # ==========================================
    # 26. PASSWORD SECRET TYPE
    # ==========================================

    def test_password_secret_type(self):

        login = LoginSchema(**self.valid_data)

        self.assertIsInstance(
            login.password,
            SecretStr,
        )

    # ==========================================
    # 27. PASSWORD MASKING
    # ==========================================

    def test_password_masking(self):

        login = LoginSchema(**self.valid_data)

        self.assertNotIn(
            self.valid_data["password"],
            repr(login),
        )

        self.assertNotIn(
            self.valid_data["password"],
            str(login),
        )

        self.assertNotIn(
            self.valid_data["password"],
            login.model_dump_json(),
        )

    # ==========================================
    # 28. PASSWORD VALIDATION ERROR MASKING
    # ==========================================

    def test_password_error_masking(self):

        data = self.valid_data.copy()
        data["password"] = "Secret!"

        with self.assertRaises(ValidationError) as context:
            LoginSchema(**data)

        self.assertNotIn(
            "Secret!",
            str(context.exception),
        )

    # ==========================================
    # 29. UNEXPECTED ADMIN FIELD
    # ==========================================

    def test_unexpected_admin_field(self):

        self.assert_invalid(
            "is_admin",
            True,
        )

    # ==========================================
    # 30. UNEXPECTED VERIFICATION FIELD
    # ==========================================

    def test_unexpected_verification_field(self):

        self.assert_invalid(
            "is_verified",
            True,
        )

    # ==========================================
    # 31. UNEXPECTED CONFIRM PASSWORD FIELD
    # ==========================================

    def test_unexpected_confirm_password(self):

        self.assert_invalid(
            "confirm_password",
            self.valid_data["password"],
        )

    # ==========================================
    # 32. UNEXPECTED SESSION TOKEN FIELD
    # ==========================================

    def test_unexpected_session_token(self):

        self.assert_invalid(
            "session_token",
            "fake-session-token",
        )

    # ==========================================
    # 33. NULL USERNAME
    # ==========================================

    def test_null_username(self):

        self.assert_invalid(
            "username",
            None,
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)