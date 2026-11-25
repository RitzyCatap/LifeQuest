
import secrets

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from security import (
    hash_password,
    verify_password,
    hash_security_answer,
    verify_security_answer,
    encrypt_sensitive_data,
    decrypt_sensitive_data,
    generate_otp,
    hash_otp,
    verify_otp
)


# TEST 1: Password hashing

password = "DemoPass123!"
password_hash = hash_password(password)

assert password_hash != password
assert verify_password(password, password_hash)
assert not verify_password("WrongPassword", password_hash)
assert hash_password(password) != password_hash

print("Password hashing: PASSED")


# TEST 2: Security answer hashing

answer_hash = hash_security_answer("Bantay")

assert verify_security_answer("bantay", answer_hash)
assert verify_security_answer("BANTAY", answer_hash)
assert verify_security_answer(" Bantay ", answer_hash)
assert not verify_security_answer("Mingming", answer_hash)

print("Security answer hashing: PASSED")


# TEST 3: AES-256-GCM encryption

encryption_key = AESGCM.generate_key(bit_length=256)

monthly_income = "25000.00"

encrypted_income = encrypt_sensitive_data(
    monthly_income,
    encryption_key
)

decrypted_income = decrypt_sensitive_data(
    encrypted_income,
    encryption_key
)

assert decrypted_income == monthly_income

assert encrypt_sensitive_data(
    monthly_income,
    encryption_key
) != encrypted_income

# Verify that modified ciphertext is rejected.

tampered_data = (
    encrypted_income[:-1]
    + bytes([encrypted_income[-1] ^ 1])
)

try:
    decrypt_sensitive_data(
        tampered_data,
        encryption_key
    )
except InvalidTag:
    pass
else:
    raise AssertionError("Tampered ciphertext was accepted.")

print("AES-256-GCM encryption: PASSED")


# TEST 4: Secure OTP generation and hashing

otp_secret_key = secrets.token_bytes(32)

otp = generate_otp()

assert len(otp) == 6
assert otp.isdigit()

otp_hash = hash_otp(otp, otp_secret_key)

wrong_otp = "000000" if otp != "000000" else "111111"

assert verify_otp(otp, otp_hash, otp_secret_key)
assert not verify_otp(wrong_otp, otp_hash, otp_secret_key)

print("OTP generation and hashing: PASSED")


print("\nAll security tests passed!")
