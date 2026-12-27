from functools import lru_cache
import secrets
from typing import List
from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


KNOWN_DEV_SECRETS = {
    "",
    "dev-secret-key-change-in-production",
    "dev-decision-token-secret-change-in-production",
    "change-this-to-a-strong-random-secret-key-in-production",
    "change-this-to-another-strong-secret-for-decision-tokens",
    "changeme",
    "secret",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Policy-Driven AI Incident Response"
    APP_ENV: str = "development"
    DEBUG: bool = True
    LOG_LEVEL: str = "INFO"
    SEED_DEMO_USERS: bool = True

    # Observability & Monitoring
    PROMETHEUS_URL: str = ""
    ELASTICSEARCH_URL: str = ""
    ELASTICSEARCH_INDEX: str = "logs-*"
    MONITORING_MODE: str = "auto"  # "auto", "live", or "simulated"

    SECRET_KEY: str = ""
    DECISION_TOKEN_SECRET: str = ""
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    DECISION_TOKEN_EXPIRE_SECONDS: int = 300

    DATABASE_URL: str = "sqlite:///./incident_response.db"

    AI_PROVIDER: str = "mock"  # "openai", "gemini", or "mock"
    OPENAI_API_KEY: str = ""
    OPENAI_MODEL: str = "gpt-4o-mini"
    GEMINI_API_KEY: str = ""
    GEMINI_MODEL: str = "gemini-2.5-flash"
    LLM_TEMPERATURE: float = 0.0

    CORRELATION_WINDOW_MINUTES: int = 15
    TOPOLOGY_HOP_LIMIT: int = 2
    RUNBOOK_TOP_R: int = 3
    MIN_CONFIDENCE_THRESHOLD: float = 0.60
    DEFAULT_HUMAN_APPROVAL_THRESHOLD: float = 0.45
    MAX_AUTO_REMEDIATION_ATTEMPTS: int = 2
    APPROVAL_TIMEOUT_SECONDS: int = 900

    DEFAULT_WARMUP_SECONDS: int = 5
    DEFAULT_VERIFICATION_WINDOW_SECONDS: int = 15
    DEFAULT_SAMPLING_INTERVAL_SECONDS: int = 3

    AUDIT_GENESIS_HASH: str = "0" * 64
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    @property
    def is_production(self) -> bool:
        return self.APP_ENV.strip().lower() in {"production", "prod"}

    @model_validator(mode="after")
    def _validate_and_initialize_secrets(self) -> "Settings":
        if self.is_production:
            if self.SECRET_KEY.strip() in KNOWN_DEV_SECRETS or len(self.SECRET_KEY.strip()) < 32:
                raise ValueError(
                    "APP_ENV=production requires a strong non-default SECRET_KEY (>= 32 characters)."
                )
            if (
                self.DECISION_TOKEN_SECRET.strip() in KNOWN_DEV_SECRETS
                or len(self.DECISION_TOKEN_SECRET.strip()) < 32
            ):
                raise ValueError(
                    "APP_ENV=production requires a strong non-default DECISION_TOKEN_SECRET (>= 32 characters)."
                )
            if self.SECRET_KEY == self.DECISION_TOKEN_SECRET:
                raise ValueError(
                    "SECRET_KEY and DECISION_TOKEN_SECRET must be distinct in production."
                )
        else:
            if not self.SECRET_KEY.strip():
                self.SECRET_KEY = secrets.token_urlsafe(48)
            if not self.DECISION_TOKEN_SECRET.strip():
                self.DECISION_TOKEN_SECRET = secrets.token_urlsafe(48)
        return self

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
