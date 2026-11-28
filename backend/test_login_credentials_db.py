import unittest

from unittest.mock import patch, MagicMock

from sqlalchemy.exc import SQLAlchemyError

from schemas import LoginSchema

from security import hash_password

from database import (
    verify_login_credentials,
    DUMMY_PASSWORD_HASH,
)


# ==========================================
# LOGIN CREDENTIAL VERIFICATION TESTS
# ==========================================

class TestLoginCredentialsDB(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        cls.valid_password = "LifeQuest123!"

        cls.valid_password_hash = hash_password(
            cls.valid_password
        )

    def setUp(self):

        self.valid_username = "Juan2026"

        self.valid_user_id = "2026-0001"

        self.user = {
            "id_number": self.valid_user_id,
            "password_hash": self.valid_password_hash,
            "is_verified": True,
        }

        self.login = LoginSchema(
            username=self.valid_username,
            password=self.valid_password,
        )

        # Mock database connection.

        self.engine_patcher = patch("database.engine")

        self.mock_engine = self.engine_patcher.start()

        self.addCleanup(self.engine_patcher.stop)

        self.mock_connection = MagicMock()

        self.mock_engine.connect.return_value \
            .__enter__.return_value = self.mock_connection

        self.mock_result = (
            self.mock_connection.execute.return_value
            .mappings.return_value
            .one_or_none
        )

        self.mock_result.return_value = self.user

    # ==========================================
    # 1. CORRECT CREDENTIALS
    # ==========================================

    def test_correct_credentials(self):

        result = verify_login_credentials(self.login)

        self.assertEqual(
            result,
            (
                "credentials_verified",
                self.valid_user_id,
            ),
        )

    # ==========================================
    # 2. INCORRECT PASSWORD
    # ==========================================

    def test_incorrect_password(self):

        login = LoginSchema(
            username=self.valid_username,
            password="WrongPassword123!",
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 3. NONEXISTENT USERNAME
    # ==========================================

    def test_nonexistent_username(self):

        self.mock_result.return_value = None

        login = LoginSchema(
            username="Unknown2026",
            password=self.valid_password,
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 4. UNVERIFIED EMAIL
    # ==========================================

    def test_unverified_email(self):

        self.user["is_verified"] = False

        result = verify_login_credentials(self.login)

        self.assertEqual(
            result,
            ("email_not_verified", None),
        )

    # ==========================================
    # 5. UNVERIFIED EMAIL WITH WRONG PASSWORD
    # ==========================================

    def test_unverified_email_wrong_password(self):

        self.user["is_verified"] = False

        login = LoginSchema(
            username=self.valid_username,
            password="WrongPassword123!",
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 6. PASSWORD CASE SENSITIVITY
    # ==========================================

    def test_password_case_sensitivity(self):

        login = LoginSchema(
            username=self.valid_username,
            password=self.valid_password.lower(),
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 7. PASSWORD WHITESPACE SENSITIVITY
    # ==========================================

    def test_password_whitespace_sensitivity(self):

        login = LoginSchema(
            username=self.valid_username,
            password=f" {self.valid_password} ",
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 8. CASE-INSENSITIVE LOOKUP QUERY
    # ==========================================

    def test_case_insensitive_lookup_query(self):

        login = LoginSchema(
            username="JUAN2026",
            password=self.valid_password,
        )

        result = verify_login_credentials(login)

        self.assertEqual(
            result,
            (
                "credentials_verified",
                self.valid_user_id,
            ),
        )

        args = self.mock_connection.execute.call_args.args

        query = str(args[0])

        parameters = args[1]

        self.assertIn(
            "LOWER(username) = LOWER(:username)",
            query,
        )

        self.assertEqual(
            parameters["username"],
            "JUAN2026",
        )

    # ==========================================
    # 9. PARAMETERIZED SQL QUERY
    # ==========================================

    def test_parameterized_query(self):

        verify_login_credentials(self.login)

        args = self.mock_connection.execute.call_args.args

        query = str(args[0])

        parameters = args[1]

        self.assertIn(":username", query)

        self.assertNotIn(
            self.valid_username,
            query,
        )

        self.assertEqual(
            parameters,
            {"username": self.valid_username},
        )

    # ==========================================
    # 10. PASSWORD NOT INCLUDED IN SQL
    # ==========================================

    def test_password_not_in_sql(self):

        verify_login_credentials(self.login)

        args = self.mock_connection.execute.call_args.args

        query = str(args[0])

        parameters = args[1]

        self.assertNotIn(
            self.valid_password,
            query,
        )

        self.assertNotIn(
            self.valid_password,
            str(parameters),
        )

        self.assertNotIn(
            "password",
            parameters,
        )

    # ==========================================
    # 11. DUMMY PASSWORD HASH VERIFICATION
    # ==========================================

    def test_dummy_password_hash_verification(self):

        self.mock_result.return_value = None

        with patch(
            "database.verify_password",
            return_value=False,
        ) as mock_verify:

            result = verify_login_credentials(self.login)

            mock_verify.assert_called_once_with(
                self.valid_password,
                DUMMY_PASSWORD_HASH,
            )

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 12. DUMMY HASH CANNOT AUTHENTICATE USER
    # ==========================================

    def test_dummy_hash_cannot_authenticate(self):

        self.mock_result.return_value = None

        with patch(
            "database.verify_password",
            return_value=True,
        ):

            result = verify_login_credentials(self.login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 13. ACTUAL ACCOUNT HASH VERIFICATION
    # ==========================================

    def test_actual_account_hash_verification(self):

        with patch(
            "database.verify_password",
            return_value=True,
        ) as mock_verify:

            result = verify_login_credentials(self.login)

            mock_verify.assert_called_once_with(
                self.valid_password,
                self.valid_password_hash,
            )

        self.assertEqual(
            result,
            (
                "credentials_verified",
                self.valid_user_id,
            ),
        )

    # ==========================================
    # 14. MALFORMED STORED PASSWORD HASH
    # ==========================================

    def test_malformed_password_hash(self):

        self.user["password_hash"] = "invalid-hash"

        result = verify_login_credentials(self.login)

        self.assertEqual(
            result,
            ("invalid_credentials", None),
        )

    # ==========================================
    # 15. IDENTICAL INVALID CREDENTIAL RESULTS
    # ==========================================

    def test_identical_invalid_credentials_results(self):

        login = LoginSchema(
            username=self.valid_username,
            password="WrongPassword123!",
        )

        wrong_password_result = verify_login_credentials(
            login
        )

        self.mock_result.return_value = None

        unknown_user_result = verify_login_credentials(
            login
        )

        self.assertEqual(
            wrong_password_result,
            unknown_user_result,
        )

    # ==========================================
    # 16. PASSWORD NOT EXPOSED IN RESULT
    # ==========================================

    def test_password_not_exposed(self):

        result = verify_login_credentials(self.login)

        self.assertNotIn(
            self.valid_password,
            str(result),
        )

    # ==========================================
    # 17. PASSWORD HASH NOT EXPOSED
    # ==========================================

    def test_password_hash_not_exposed(self):

        result = verify_login_credentials(self.login)

        self.assertNotIn(
            self.valid_password_hash,
            str(result),
        )

    # ==========================================
    # 18. DATABASE EXCEPTION PROPAGATION
    # ==========================================

    def test_database_exception(self):

        self.mock_connection.execute.side_effect = (
            SQLAlchemyError("Simulated database error")
        )

        with self.assertRaises(SQLAlchemyError):

            verify_login_credentials(self.login)

    # ==========================================
    # 19. NO SESSION OR DATABASE WRITE
    # ==========================================

    def test_no_session_or_database_write(self):

        verify_login_credentials(self.login)

        self.mock_connection.execute.assert_called_once()

        args = self.mock_connection.execute.call_args.args

        query = str(args[0]).strip().upper()

        self.assertTrue(query.startswith("SELECT"))

        self.mock_connection.commit.assert_not_called()

        self.mock_engine.begin.assert_not_called()

    # ==========================================
    # 20. DUMMY HASH FORMAT
    # ==========================================

    def test_dummy_hash_format(self):

        self.assertTrue(
            DUMMY_PASSWORD_HASH.startswith(
                "pbkdf2_sha256$"
            )
        )


# ==========================================
# RUN AUTOMATED TESTS
# ==========================================

if __name__ == "__main__":

    unittest.main(verbosity=2)