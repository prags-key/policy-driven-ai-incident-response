from functools import lru_cache
from typing import List
from pydantic_settings import BaseSettings, SettingsConfigDict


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

    # Observability & Monitoring
    PROMETHEUS_URL: str = ""
    ELASTICSEARCH_URL: str = ""
    ELASTICSEARCH_INDEX: str = "logs-*"
    MONITORING_MODE: str = "auto"  # "auto", "live", or "simulated"

    SECRET_KEY: str = "dev-secret-key-change-in-production"
    DECISION_TOKEN_SECRET: str = "dev-decision-token-secret-change-in-production"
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
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
