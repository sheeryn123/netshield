"""Tests for authentication and security utilities."""

import pytest
from datetime import timedelta

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_access_token,
    decode_refresh_token,
)


class TestPasswordHashing:
    def test_hash_password_returns_hash(self):
        hashed = hash_password("secure_password_123")
        assert hashed != "secure_password_123"
        assert len(hashed) > 20

    def test_verify_correct_password(self):
        hashed = hash_password("my_password")
        assert verify_password("my_password", hashed) is True

    def test_verify_incorrect_password(self):
        hashed = hash_password("my_password")
        assert verify_password("wrong_password", hashed) is False

    def test_different_passwords_different_hashes(self):
        hash1 = hash_password("password1")
        hash2 = hash_password("password2")
        assert hash1 != hash2

    def test_same_password_different_hashes(self):
        hash1 = hash_password("same_password")
        hash2 = hash_password("same_password")
        # bcrypt uses random salts, so hashes differ
        assert hash1 != hash2
        # But both should verify correctly
        assert verify_password("same_password", hash1)
        assert verify_password("same_password", hash2)


class TestJWTTokens:
    def test_create_and_decode_access_token(self):
        data = {"sub": 1, "role": "admin"}
        token = create_access_token(data)
        payload = decode_access_token(token)
        assert payload is not None
        assert payload["sub"] == 1
        assert payload["role"] == "admin"
        assert payload["type"] == "access"

    def test_create_and_decode_refresh_token(self):
        data = {"sub": 42}
        token = create_refresh_token(data)
        payload = decode_refresh_token(token)
        assert payload is not None
        assert payload["sub"] == 42
        assert payload["type"] == "refresh"

    def test_access_token_cannot_decode_as_refresh(self):
        token = create_access_token({"sub": 1})
        result = decode_refresh_token(token)
        assert result is None

    def test_refresh_token_cannot_decode_as_access(self):
        token = create_refresh_token({"sub": 1})
        result = decode_access_token(token)
        assert result is None

    def test_invalid_token_returns_none(self):
        assert decode_access_token("invalid.token.here") is None
        assert decode_refresh_token("invalid.token.here") is None

    def test_empty_token_returns_none(self):
        assert decode_access_token("") is None
        assert decode_refresh_token("") is None

    def test_custom_expiration(self):
        data = {"sub": 1}
        token = create_access_token(data, expires_delta=timedelta(hours=2))
        payload = decode_access_token(token)
        assert payload is not None
        assert payload["sub"] == 1

    def test_token_contains_exp_claim(self):
        data = {"sub": 1}
        token = create_access_token(data)
        payload = decode_access_token(token)
        assert "exp" in payload
