"""Application configuration loaded from environment variables."""

from typing import List
from pydantic_settings import BaseSettings
from pydantic import field_validator


class Settings(BaseSettings):
    # Application
    APP_NAME: str = "NetShield"
    APP_ENV: str = "development"
    DEBUG: bool = True
    LOG_LEVEL: str = "INFO"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://netshield:netshield_secret@localhost:5432/netshield"
    DATABASE_POOL_SIZE: int = 20
    DATABASE_MAX_OVERFLOW: int = 10

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"
    REDIS_PASSWORD: str = ""

    # JWT
    JWT_SECRET_KEY: str = "change-this-to-a-secure-random-string-in-production"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 30
    JWT_REFRESH_TOKEN_EXPIRE_DAYS: int = 7

    # Kafka
    KAFKA_BOOTSTRAP_SERVERS: str = "localhost:9092"
    KAFKA_TOPIC_PACKETS: str = "netshield.packets"
    KAFKA_TOPIC_ALERTS: str = "netshield.alerts"
    KAFKA_CONSUMER_GROUP: str = "netshield-consumer"

    # Packet Capture
    CAPTURE_INTERFACE: str = "eth0"
    CAPTURE_BPF_FILTER: str = ""
    CAPTURE_SNAP_LENGTH: int = 65535
    CAPTURE_BUFFER_SIZE: int = 2097152

    # ML Models
    MODEL_DIR: str = "./models"
    MODEL_ENSEMBLE_PATH: str = "./models/ensemble_model.pkl"
    MODEL_AUTOENCODER_PATH: str = "./models/autoencoder.pth"
    ANOMALY_THRESHOLD: float = 0.85
    PREDICTION_BATCH_SIZE: int = 64

    # Alerting
    ALERT_EMAIL_ENABLED: bool = False
    ALERT_EMAIL_SMTP_HOST: str = "smtp.gmail.com"
    ALERT_EMAIL_SMTP_PORT: int = 587
    ALERT_EMAIL_FROM: str = "alerts@netshield.local"
    ALERT_EMAIL_TO: str = "admin@netshield.local"
    ALERT_EMAIL_PASSWORD: str = ""

    ALERT_WEBHOOK_ENABLED: bool = False
    ALERT_WEBHOOK_URL: str = ""

    ALERT_SIEM_ENABLED: bool = False
    ALERT_SIEM_HOST: str = "localhost"
    ALERT_SIEM_PORT: int = 514
    ALERT_SIEM_PROTOCOL: str = "udp"

    # CORS
    CORS_ORIGINS: str = "http://localhost:3000,http://localhost:5173"

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 60

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: str) -> str:
        return v

    @property
    def cors_origins_list(self) -> List[str]:
        return [origin.strip() for origin in self.CORS_ORIGINS.split(",")]

    @property
    def is_testing(self) -> bool:
        return self.APP_ENV == "testing"

    @property
    def is_production(self) -> bool:
        return self.APP_ENV == "production"

    model_config = {"env_file": ".env", "env_file_encoding": "utf-8", "extra": "ignore"}


settings = Settings()
