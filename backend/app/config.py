from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Settings read from environment variables, then the repo-root .env.local, then .env."""

    model_config = SettingsConfigDict(env_file=(REPO_ROOT / ".env", REPO_ROOT / ".env.local"), extra="ignore")

    app_name: str = "Vulnerability Intelligence Platform API"
    app_env: str = "development"
    database_url: SecretStr | None = None
    nvd_api_key: SecretStr | None = None
