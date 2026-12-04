
import hashlib
import hmac
import secrets
import base64
import re

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ==========================================
# SECURITY CONFIGURATION
# ==========================================

PBKDF2_ITERATIONS = 600_000
SALT_LENGTH = 16
HASH_LENGTH = 32

LOGIN_CHALLENGE_TOKEN_BYTES = 32
LOGIN_CHALLENGE_TOKEN_LENGTH = 43
LOGIN_CHALLENGE_HASH_LENGTH = 64


# ==========================================
# PASSWORD HASHING
# ==========================================

def hash_password(password: str) -> str:
    salt = secrets.token_bytes(SALT_LENGTH)

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        PBKDF2_ITERATIONS,
        dklen=HASH_LENGTH
    )

    salt_encoded = base64.b64encode(salt).decode("utf-8")
    hash_encoded = base64.b64encode(password_hash).decode("utf-8")

    return (
        f"pbkdf2_sha256$"
        f"{PBKDF2_ITERATIONS}$"
        f"{salt_encoded}$"
        f"{hash_encoded}"
    )


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        algorithm, iterations, salt_encoded, hash_encoded = (
            stored_hash.split("$")
        )

        if algorithm != "pbkdf2_sha256":
            return False

        iterations = int(iterations)

        if not 1 <= iterations <= 2_000_000:
            return False

        salt = base64.b64decode(salt_encoded, validate=True)
        original_hash = base64.b64decode(
            hash_encoded,
            validate=True
        )

        if len(salt) != SALT_LENGTH:
            return False

        if len(original_hash) != HASH_LENGTH:
            return False

        computed_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations,
            dklen=HASH_LENGTH
        )

        return hmac.compare_digest(
            computed_hash,
            original_hash
        )

    except (ValueError, TypeError, AttributeError):
        return False


# ==========================================
# SECURITY ANSWER HASHING
# ==========================================

def normalize_security_answer(answer: str) -> str:
    return answer.strip().casefold()


def hash_security_answer(answer: str) -> str:
    normalized_answer = normalize_security_answer(answer)

    return hash_password(normalized_answer)


def verify_security_answer(
    answer: str,
    stored_hash: str
) -> bool:

    normalized_answer = normalize_security_answer(answer)

    return verify_password(
        normalized_answer,
        stored_hash
    )


# ==========================================
# AES-256-GCM ENCRYPTION
# ==========================================

def encrypt_sensitive_data(
    plaintext: str,
    key: bytes
) -> bytes:

    if len(key) != 32:
        raise ValueError(
            "AES-256 requires a 32-byte encryption key."
        )

    aesgcm = AESGCM(key)

    nonce = secrets.token_bytes(12)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext.encode("utf-8"),
        None
    )

    return nonce + ciphertext


def decrypt_sensitive_data(
    encrypted_data: bytes,
    key: bytes
) -> str:

    if len(key) != 32:
        raise ValueError(
            "AES-256 requires a 32-byte encryption key."
        )

    encrypted_data = bytes(encrypted_data)

    if len(encrypted_data) < 28:
        raise ValueError("Invalid encrypted data.")

    nonce = encrypted_data[:12]
    ciphertext = encrypted_data[12:]

    aesgcm = AESGCM(key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        None
    )

    return plaintext.decode("utf-8")


# ==========================================
# SECURE OTP GENERATION AND HASHING
# ==========================================

def generate_otp() -> str:
    return f"{secrets.randbelow(1_000_000):06d}"


def hash_otp(otp: str, secret_key: bytes) -> str:
    if len(secret_key) < 32:
        raise ValueError(
            "OTP secret key must be at least 32 bytes."
        )

    return hmac.new(
        secret_key,
        otp.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def verify_otp(
    otp: str,
    stored_hash: str,
    secret_key: bytes
) -> bool:

    computed_hash = hash_otp(otp, secret_key)

    return hmac.compare_digest(
        computed_hash,
        stored_hash
    )



# ==========================================
# SECURE LOGIN CHALLENGE TOKENS
# ==========================================

def generate_login_challenge_token() -> str:
    """
    Generate a cryptographically secure login
    challenge token containing 256 bits of randomness.
    """

    return secrets.token_urlsafe(
        LOGIN_CHALLENGE_TOKEN_BYTES
    )


def hash_login_challenge_token(token: str) -> str:
    """
    Validate and hash a login challenge token
    before storing it in the database.
    """

    if not isinstance(token, str):
        raise ValueError(
            "Invalid login challenge token."
        )

    if len(token) != LOGIN_CHALLENGE_TOKEN_LENGTH:
        raise ValueError(
            "Invalid login challenge token."
        )

    if re.fullmatch(
        r"[A-Za-z0-9_-]{43}",
        token
    ) is None:
        raise ValueError(
            "Invalid login challenge token."
        )

    return hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()


def verify_login_challenge_token(
    token: str,
    stored_hash: str
) -> bool:
    """
    Verify a login challenge token using
    constant-time hash comparison.
    """

    if not isinstance(stored_hash, str):
        return False

    if len(stored_hash) != LOGIN_CHALLENGE_HASH_LENGTH:
        return False

    if re.fullmatch(
        r"[0-9a-f]{64}",
        stored_hash
    ) is None:
        return False

    try:
        computed_hash = hash_login_challenge_token(
            token
        )

        return hmac.compare_digest(
            computed_hash,
            stored_hash
        )

    except (ValueError, TypeError):
        return False



# ==========================================
# SESSION AND CSRF TOKEN SECURITY
# ==========================================

SESSION_TOKEN_BYTES = 32
SESSION_TOKEN_LENGTH = 43


def generate_session_token() -> str:

    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def generate_csrf_token() -> str:

    return secrets.token_urlsafe(SESSION_TOKEN_BYTES)


def hash_session_token(token: str) -> str:

    if not isinstance(token, str):
        raise ValueError("Invalid session token.")

    if re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
        raise ValueError("Invalid session token.")

    return hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()


def hash_csrf_token(token: str) -> str:

    if not isinstance(token, str):
        raise ValueError("Invalid CSRF token.")

    if re.fullmatch(r"[A-Za-z0-9_-]{43}", token) is None:
        raise ValueError("Invalid CSRF token.")

    return hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()


def verify_csrf_token(
    token: str,
    stored_hash: str,
) -> bool:

    if not isinstance(stored_hash, str):
        return False

    if re.fullmatch(r"[0-9a-f]{64}", stored_hash) is None:
        return False

    try:

        computed_hash = hash_csrf_token(token)

        return hmac.compare_digest(
            computed_hash,
            stored_hash,
        )

    except (ValueError, TypeError):

        return False


# ==========================================
# PASSWORD RECOVERY TOKEN SECURITY
# ==========================================

RECOVERY_TOKEN_BYTES = 32
RECOVERY_TOKEN_LENGTH = 43


def generate_recovery_token() -> str:
    return secrets.token_urlsafe(
        RECOVERY_TOKEN_BYTES
    )


def hash_recovery_token(token: str) -> str:

    if not isinstance(token, str):
        raise ValueError(
            "Invalid password recovery token."
        )

    if re.fullmatch(
        r"[A-Za-z0-9_-]{43}",
        token,
    ) is None:
        raise ValueError(
            "Invalid password recovery token."
        )

    return hashlib.sha256(
        token.encode("ascii")
    ).hexdigest()


def verify_recovery_token(
    token: str,
    stored_hash: str,
) -> bool:

    if not isinstance(stored_hash, str):
        return False

    if re.fullmatch(
        r"[0-9a-f]{64}",
        stored_hash,
    ) is None:
        return False

    try:
        computed_hash = hash_recovery_token(token)

        return hmac.compare_digest(
            computed_hash,
            stored_hash,
        )

    except (ValueError, TypeError):
        return False