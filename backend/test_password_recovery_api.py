import unittest

from unittest.mock import patch, AsyncMock

from fastapi.testclient import TestClient

from main import app


class TestPasswordRecoveryAPI(unittest.TestCase):

    def setUp(self):

        self.client = TestClient(
            app,
            client=("127.0.0.1", 50000),
        )

        self.token = "A" * 43

        self.forgot_payload = {
            "email": "test@example.com",
            "captcha_token": "test-captcha-token",
        }

        self.otp_payload = {
            "challenge_token": self.token,
            "otp": "123456",
        }

        self.password_payload = {
            "challenge_token": self.token,
            "new_password": "LifeQuest@2026",
            "confirm_password": "LifeQuest@2026",
        }

    def tearDown(self):

        self.client.close()

    # ======================================
    # FORGOT PASSWORD TESTS
    # ======================================

    @patch(
        "password_recovery_router.verify_captcha",
        new_callable=AsyncMock,
    )
    def test_invalid_captcha(self, captcha):

        captcha.return_value = False

        response = self.client.post(
            "/forgot-password",
            json=self.forgot_payload,
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(
            response.json()["result"],
            "invalid_captcha",
        )

    @patch(
        "password_recovery_router.process_forgot_password"
    )
    @patch(
        "password_recovery_router.verify_captcha",
        new_callable=AsyncMock,
    )
    def test_forgot_password_success(
        self,
        captcha,
        process,
    ):

        captcha.return_value = True

        process.return_value = {
            "result": "recovery_otp_required",
            "challenge_token": self.token,
            "email_sent": True,
            "otp": "123456",
            "recipient_email": "test@example.com",
        }

        response = self.client.post(
            "/forgot-password",
            json=self.forgot_payload,
        )

        self.assertEqual(response.status_code, 200)

        body = response.json()

        self.assertEqual(
            body["result"],
            "recovery_otp_required",
        )

        self.assertNotIn("otp", body)
        self.assertNotIn("recipient_email", body)
        self.assertNotIn("email_sent", body)

        self.assertEqual(
            response.headers["Cache-Control"],
            "no-store",
        )

    @patch(
        "password_recovery_router.process_forgot_password"
    )
    @patch(
        "password_recovery_router.verify_captcha",
        new_callable=AsyncMock,
    )
    def test_unknown_email_generic_response(
        self,
        captcha,
        process,
    ):

        captcha.return_value = True

        process.return_value = {
            "result": "recovery_unavailable",
        }

        response = self.client.post(
            "/forgot-password",
            json=self.forgot_payload,
        )

        self.assertEqual(response.status_code, 200)

        self.assertEqual(
            response.json()["result"],
            "recovery_otp_required",
        )

        self.assertEqual(
            len(response.json()["challenge_token"]),
            43,
        )

    def test_invalid_email(self):

        response = self.client.post(
            "/forgot-password",
            json={
                "email": "invalid-email",
                "captcha_token": "test-token",
            },
        )

        self.assertEqual(response.status_code, 422)

    # ======================================
    # CHANGE PASSWORD TESTS
    # ======================================

    def test_change_password_requires_session(self):

        response = self.client.post(
            "/change-password",
            json={
                "current_password": "LifeQuest@2025",
            },
        )

        self.assertEqual(response.status_code, 401)

    @patch(
        "password_recovery_router.process_change_password"
    )
    def test_invalid_csrf(self, process):

        process.return_value = {
            "result": "invalid_csrf",
        }

        self.client.cookies.set(
            "lifequest_session",
            self.token,
        )

        response = self.client.post(
            "/change-password",
            json={
                "current_password": "LifeQuest@2025",
            },
        )

        self.assertEqual(response.status_code, 403)

    @patch(
        "password_recovery_router.process_change_password"
    )
    def test_incorrect_current_password(self, process):

        process.return_value = {
            "result": "invalid_current_password",
        }

        self.client.cookies.set(
            "lifequest_session",
            self.token,
        )

        response = self.client.post(
            "/change-password",
            headers={
                "X-CSRF-Token": self.token,
            },
            json={
                "current_password": "Incorrect@2026",
            },
        )

        self.assertEqual(response.status_code, 400)

    # ======================================
    # OTP VERIFICATION TESTS
    # ======================================

    def test_invalid_otp_format(self):

        response = self.client.post(
            "/recovery/verify-otp",
            json={
                "challenge_token": self.token,
                "otp": "ABC123",
            },
        )

        self.assertEqual(response.status_code, 422)

    @patch(
        "password_recovery_router.verify_password_recovery_otp"
    )
    def test_incorrect_otp(self, verify):

        verify.return_value = {
            "result": "invalid_otp",
        }

        response = self.client.post(
            "/recovery/verify-otp",
            json=self.otp_payload,
        )

        self.assertEqual(response.status_code, 400)

        self.assertNotIn(
            "security_questions",
            response.json(),
        )

    @patch(
        "password_recovery_router.verify_password_recovery_otp"
    )
    def test_otp_attempt_limit(self, verify):

        verify.return_value = {
            "result": "otp_attempts_exceeded",
        }

        response = self.client.post(
            "/recovery/verify-otp",
            json=self.otp_payload,
        )

        self.assertEqual(response.status_code, 429)

    @patch(
        "password_recovery_router.verify_password_recovery_otp"
    )
    def test_otp_success_returns_questions(self, verify):

        verify.return_value = {
            "result": "security_answers_required",
            "security_questions": [
                {
                    "question_id": number,
                    "question_text": f"Question {number}",
                    "answer_hash": "private-hash",
                }
                for number in range(1, 4)
            ],
        }

        response = self.client.post(
            "/recovery/verify-otp",
            json=self.otp_payload,
        )

        self.assertEqual(response.status_code, 200)

        questions = response.json()["security_questions"]

        self.assertEqual(len(questions), 3)

        for question in questions:

            self.assertNotIn(
                "answer_hash",
                question,
            )

    # ======================================
    # OTP RESEND TESTS
    # ======================================

    @patch(
        "password_recovery_router.process_recovery_otp_resend"
    )
    def test_resend_hides_otp(self, process):

        process.return_value = {
            "result": "recovery_otp_resent",
            "otp": "654321",
            "recipient_email": "test@example.com",
        }

        response = self.client.post(
            "/recovery/resend-otp",
            json={
                "challenge_token": self.token,
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertNotIn("otp", response.json())
        self.assertNotIn(
            "recipient_email",
            response.json(),
        )

    # ======================================
    # PASSWORD COMPLETION TESTS
    # ======================================

    def test_weak_password(self):

        payload = {
            **self.password_payload,
            "new_password": "password",
            "confirm_password": "password",
        }

        response = self.client.post(
            "/recovery/complete",
            json=payload,
        )

        self.assertEqual(response.status_code, 422)

    def test_password_confirmation_mismatch(self):

        payload = {
            **self.password_payload,
            "confirm_password": "Different@2026",
        }

        response = self.client.post(
            "/recovery/complete",
            json=payload,
        )

        self.assertEqual(response.status_code, 422)

    @patch(
        "password_recovery_router.complete_password_recovery"
    )
    def test_completion_requires_otp(self, complete):

        complete.return_value = {
            "result": "otp_verification_required",
        }

        response = self.client.post(
            "/recovery/complete",
            json=self.password_payload,
        )

        self.assertEqual(response.status_code, 403)

    @patch(
        "password_recovery_router.complete_password_recovery"
    )
    def test_completion_requires_answers(self, complete):

        complete.return_value = {
            "result": "security_answers_required",
        }

        response = self.client.post(
            "/recovery/complete",
            json=self.password_payload,
        )

        self.assertEqual(response.status_code, 403)

    @patch(
        "password_recovery_router.complete_password_recovery"
    )
    def test_password_reuse_rejected(self, complete):

        complete.return_value = {
            "result": "password_reused",
        }

        response = self.client.post(
            "/recovery/complete",
            json=self.password_payload,
        )

        self.assertEqual(response.status_code, 400)

    @patch(
        "password_recovery_router.complete_password_recovery"
    )
    def test_password_reset_success(self, complete):

        complete.return_value = {
            "result": "password_reset_success",
        }

        response = self.client.post(
            "/recovery/complete",
            json=self.password_payload,
        )

        self.assertEqual(response.status_code, 200)

        self.assertTrue(
            response.json()["reauthentication_required"]
        )

        self.assertIn(
            "lifequest_session=",
            response.headers.get("set-cookie", ""),
        )

    @patch(
        "password_recovery_router.complete_password_recovery"
    )
    def test_invalid_recovery_token(self, complete):

        complete.return_value = {
            "result": "invalid_recovery",
        }

        response = self.client.post(
            "/recovery/complete",
            json=self.password_payload,
        )

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":

    unittest.main()