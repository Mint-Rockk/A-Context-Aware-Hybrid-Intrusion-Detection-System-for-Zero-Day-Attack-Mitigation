import os


class Settings:
    database_url: str = os.getenv("DATABASE_URL", "sqlite:///./vigilix.db")
    model_dir: str = os.getenv("MODEL_DIR", "../ml/models")
    max_upload_size_mb: int = int(os.getenv("MAX_UPLOAD_SIZE_MB", "20"))
    api_key: str = os.getenv("API_KEY", "")
    cors_origins: list[str] = [o.strip() for o in os.getenv("CORS_ORIGINS", "*").split(",") if o.strip()]
    strict_postgres: bool = os.getenv("STRICT_POSTGRES", "false").lower() == "true"
    uploads_dir: str = os.getenv("UPLOADS_DIR", "./uploads")
    enforce_roles: bool = os.getenv("ENFORCE_ROLES", "false").lower() == "true"
    allowed_writer_roles: list[str] = [
        r.strip().lower() for r in os.getenv("ALLOWED_WRITER_ROLES", "admin,analyst").split(",") if r.strip()
    ]
    allowed_reader_roles: list[str] = [
        r.strip().lower() for r in os.getenv("ALLOWED_READER_ROLES", "admin,analyst,viewer").split(",") if r.strip()
    ]
    rate_limit_per_minute: int = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))
    auth_required: bool = os.getenv("AUTH_REQUIRED", "true").lower() == "true"
    jwt_secret: str = os.getenv("JWT_SECRET", "change-this-jwt-secret")
    jwt_algorithm: str = os.getenv("JWT_ALGORITHM", "HS256")
    access_token_expire_minutes: int = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "60"))
    default_admin_user: str = os.getenv("DEFAULT_ADMIN_USER", "admin")
    default_admin_password: str = os.getenv("DEFAULT_ADMIN_PASSWORD", "admin123")
    default_analyst_user: str = os.getenv("DEFAULT_ANALYST_USER", "analyst")
    default_analyst_password: str = os.getenv("DEFAULT_ANALYST_PASSWORD", "analyst123")


settings = Settings()
