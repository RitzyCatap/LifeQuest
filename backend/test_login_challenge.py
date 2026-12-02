
import hashlib
import unittest

from security import (
    generate_login_challenge_token,
    hash_login_challenge_token,
    verify_login_challenge_token,
    LOGIN_CHALLENGE_TOKEN_LENGTH,
    LOGIN_CHALLENGE_HASH_LENGTH,
)


class TestLoginChallengeSecurity(unittest.TestCase):

    def setUp(self):

        self.token = generate_login_challenge_token()

        self.token_hash = hash_login_challenge_token(
            self.token
        )

    # ==========================================
    # TOKEN GENERATION TESTS
    # ==========================================

    def test_token_type(self):

        self.assertIsInstance(self.token, str)

    def test_token_length(self):

        self.assertEqual(
            len(self.token),
            LOGIN_CHALLENGE_TOKEN_LENGTH
        )

    def test_token_url_safe_format(self):

        self.assertRegex(
            self.token,
            r"^[A-Za-z0-9_-]{43}$"
        )

    def test_token_uniqueness(self):

        tokens = {
            generate_login_challenge_token()
            for _ in range(1000)
        }

        self.assertEqual(len(tokens), 1000)

    # ==========================================
    # TOKEN HASHING TESTS
    # ==========================================

    def test_hash_length(self):

        self.assertEqual(
            len(self.token_hash),
            LOGIN_CHALLENGE_HASH_LENGTH
        )

    def test_hash_format(self):

        self.assertRegex(
            self.token_hash,
            r"^[0-9a-f]{64}$"
        )

    def test_hash_matches_sha256(self):

        expected_hash = hashlib.sha256(
            self.token.encode("ascii")
        ).hexdigest()

        self.assertEqual(
            self.token_hash,
            expected_hash
        )

    def test_hash_is_deterministic(self):

        self.assertEqual(
            hash_login_challenge_token(self.token),
            self.token_hash
        )

    def test_different_tokens_have_different_hashes(self):

        different_token = generate_login_challenge_token()

        self.assertNotEqual(
            hash_login_challenge_token(different_token),
            self.token_hash
        )

    def test_hash_is_not_plaintext_token(self):

        self.assertNotEqual(
            self.token,
            self.token_hash
        )

    # ==========================================
    # INVALID TOKEN HASHING TESTS
    # ==========================================

    def test_hash_rejects_empty_token(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token("")

    def test_hash_rejects_short_token(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token("A" * 42)

    def test_hash_rejects_long_token(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token("A" * 44)

    def test_hash_rejects_special_characters(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token("A" * 42 + "!")

    def test_hash_rejects_whitespace(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token("A" * 42 + " ")

    def test_hash_rejects_unicode(self):

        with self.assertRaises(ValueError):

            hash_login_challenge_token(
                "A" * 42 + "\u00e9"
            )

    def test_hash_rejects_non_string_token(self):

        for invalid_token in (None, 123, b"token", []):

            with self.subTest(token=invalid_token):

                with self.assertRaises(ValueError):

                    hash_login_challenge_token(
                        invalid_token
                    )

    # ==========================================
    # TOKEN VERIFICATION TESTS
    # ==========================================

    def test_correct_token(self):

        self.assertTrue(
            verify_login_challenge_token(
                self.token,
                self.token_hash
            )
        )

    def test_incorrect_token(self):

        self.assertFalse(
            verify_login_challenge_token(
                generate_login_challenge_token(),
                self.token_hash
            )
        )

    def test_modified_token(self):

        replacement = (
            "B" if self.token[0] == "A" else "A"
        )

        modified_token = replacement + self.token[1:]

        self.assertFalse(
            verify_login_challenge_token(
                modified_token,
                self.token_hash
            )
        )

    def test_empty_token(self):

        self.assertFalse(
            verify_login_challenge_token(
                "",
                self.token_hash
            )
        )

    def test_invalid_token_format(self):

        self.assertFalse(
            verify_login_challenge_token(
                "A" * 42 + "!",
                self.token_hash
            )
        )

    def test_non_string_token(self):

        for invalid_token in (None, 123, b"token", []):

            with self.subTest(token=invalid_token):

                self.assertFalse(
                    verify_login_challenge_token(
                        invalid_token,
                        self.token_hash
                    )
                )

    # ==========================================
    # INVALID STORED HASH TESTS
    # ==========================================

    def test_empty_stored_hash(self):

        self.assertFalse(
            verify_login_challenge_token(
                self.token,
                ""
            )
        )

    def test_short_stored_hash(self):

        self.assertFalse(
            verify_login_challenge_token(
                self.token,
                "a" * 63
            )
        )

    def test_long_stored_hash(self):

        self.assertFalse(
            verify_login_challenge_token(
                self.token,
                "a" * 65
            )
        )

    def test_invalid_stored_hash_format(self):

        self.assertFalse(
            verify_login_challenge_token(
                self.token,
                "g" * 64
            )
        )

    def test_uppercase_stored_hash(self):

        self.assertFalse(
            verify_login_challenge_token(
                self.token,
                "A" * 64
            )
        )

    def test_non_string_stored_hash(self):

        for invalid_hash in (None, 123, b"hash", []):

            with self.subTest(stored_hash=invalid_hash):

                self.assertFalse(
                    verify_login_challenge_token(
                        self.token,
                        invalid_hash
                    )
                )


if __name__ == "__main__":

    unittest.main(verbosity=2)

