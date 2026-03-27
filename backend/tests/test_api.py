"""Tests for API endpoints (unit-level, no database)."""

import pytest
from datetime import datetime, timezone

from app.core.security import create_access_token, hash_password
from app.schemas.user import UserCreate, UserLogin, UserResponse
from app.schemas.alert import AlertCreate, AlertUpdate
from app.schemas.traffic import TrafficQueryParams


class TestUserSchemas:
    def test_user_create_valid(self):
        user = UserCreate(
            username="testuser",
            email="test@example.com",
            password="securepass123",
            full_name="Test User",
        )
        assert user.username == "testuser"
        assert user.email == "test@example.com"

    def test_user_create_short_username(self):
        with pytest.raises(Exception):
            UserCreate(
                username="ab",
                email="test@example.com",
                password="securepass123",
            )

    def test_user_create_invalid_username_chars(self):
        with pytest.raises(Exception):
            UserCreate(
                username="user name",
                email="test@example.com",
                password="securepass123",
            )

    def test_user_create_short_password(self):
        with pytest.raises(Exception):
            UserCreate(
                username="testuser",
                email="test@example.com",
                password="short",
            )

    def test_user_login_valid(self):
        login = UserLogin(username="testuser", password="password123")
        assert login.username == "testuser"


class TestAlertSchemas:
    def test_alert_create_valid(self):
        alert = AlertCreate(
            severity="high",
            category="dos",
            title="Test Alert",
            src_ip="10.0.0.1",
            confidence=0.95,
        )
        assert alert.severity == "high"

    def test_alert_create_invalid_severity(self):
        with pytest.raises(Exception):
            AlertCreate(
                severity="ultra_high",
                category="dos",
                title="Test",
            )

    def test_alert_update_valid(self):
        update = AlertUpdate(status="resolved", resolution_notes="False alarm")
        assert update.status == "resolved"

    def test_alert_update_invalid_status(self):
        with pytest.raises(Exception):
            AlertUpdate(status="deleted")


class TestTrafficSchemas:
    def test_query_params_defaults(self):
        params = TrafficQueryParams()
        assert params.limit == 100
        assert params.offset == 0
        assert params.sort_by == "timestamp"
        assert params.sort_order == "desc"

    def test_query_params_custom(self):
        params = TrafficQueryParams(
            src_ip="10.0.0.1",
            limit=50,
            sort_by="packet_size",
            sort_order="asc",
        )
        assert params.src_ip == "10.0.0.1"
        assert params.limit == 50

    def test_query_params_invalid_sort(self):
        with pytest.raises(Exception):
            TrafficQueryParams(sort_by="invalid_field")

    def test_query_params_limit_bounds(self):
        with pytest.raises(Exception):
            TrafficQueryParams(limit=5000)

    def test_confidence_range(self):
        params = TrafficQueryParams(min_confidence=0.5)
        assert params.min_confidence == 0.5

        with pytest.raises(Exception):
            TrafficQueryParams(min_confidence=1.5)


class TestTokenIntegration:
    def test_create_token_for_user(self):
        token = create_access_token({"sub": 1, "role": "analyst"})
        assert isinstance(token, str)
        assert len(token) > 20
