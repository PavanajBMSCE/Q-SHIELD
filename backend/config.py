"""Runtime configuration and safety checks for Q-SHIELD.

The default profile is for a local developer workstation. It binds to loopback,
keeps Flask debug mode disabled, and allows only the local Vite dev/preview
origins. A random environment-provided SECRET_KEY is required before starting
the application outside its pytest configuration.
"""

from __future__ import annotations

import os
from urllib.parse import urlsplit

from archive_validation import MAX_ARCHIVE_BYTES

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_CORS_ORIGINS = (
    "http://127.0.0.1:5173",
    "http://localhost:5173",
    "http://127.0.0.1:4173",
    "http://localhost:4173",
)


def _env_bool(name: str, default: bool = False) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off", ""}:
        return False
    raise ValueError(f"{name} must be one of true/false, 1/0, yes/no, or on/off")


def _parse_port() -> int:
    raw = os.getenv("QSHIELD_PORT", "5000").strip()
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError("QSHIELD_PORT must be an integer between 1 and 65535") from exc
    if not 1 <= port <= 65535:
        raise ValueError("QSHIELD_PORT must be an integer between 1 and 65535")
    return port


def parse_cors_origins(value: str | None) -> tuple[str, ...]:
    """Parse exact HTTP(S) origins; wildcard, paths, credentials and opaque URLs are rejected."""
    if value is None:
        return DEFAULT_CORS_ORIGINS

    raw_origins = [item.strip() for item in value.split(",") if item.strip()]
    if not raw_origins:
        raise ValueError("QSHIELD_CORS_ORIGINS must contain at least one exact origin")

    normalized: list[str] = []
    for origin in raw_origins:
        if origin == "*":
            raise ValueError("Wildcard CORS origins are not permitted")
        try:
            parsed = urlsplit(origin)
            # Accessing .port validates malformed/out-of-range ports.
            _ = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid CORS origin: {origin!r}") from exc

        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path not in {"", "/"}
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError(
                f"CORS entries must be exact HTTP(S) origins without paths or credentials: {origin!r}"
            )

        host = parsed.hostname.lower()
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        canonical = f"{parsed.scheme.lower()}://{host}"
        if parsed.port is not None:
            canonical += f":{parsed.port}"
        if canonical not in normalized:
            normalized.append(canonical)

    return tuple(normalized)


class Config:
    ENVIRONMENT = os.getenv("QSHIELD_ENV", "development").strip().lower()
    TESTING = ENVIRONMENT == "test"

    # Tests use an isolated, non-production key. All actual server runs require
    # a randomly generated environment-provided SECRET_KEY.
    SECRET_KEY = os.getenv("SECRET_KEY") or (
        "qshield-test-only-not-for-runtime" if TESTING else None
    )

    DEBUG = _env_bool("QSHIELD_DEBUG", False)
    HOST = os.getenv("QSHIELD_HOST", "127.0.0.1").strip()
    PORT = _parse_port()
    ALLOW_REMOTE_BIND = _env_bool("QSHIELD_ALLOW_REMOTE_BIND", False)
    CORS_ORIGINS = parse_cors_origins(os.getenv("QSHIELD_CORS_ORIGINS"))

    DATABASE_PATH = os.path.join(BASE_DIR, "database", "qshield.db")
    UPLOAD_FOLDER = os.path.join(BASE_DIR, "uploads")
    MAX_CONTENT_LENGTH = 2 * MAX_ARCHIVE_BYTES + 2 * 1024 * 1024      # two archives and the form fields
    ALLOWED_EXTENSIONS = {"zip"}

    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = ENVIRONMENT == "production"

    @classmethod
    def validate_runtime(cls, config=None) -> None:
        """Fail closed before serving requests when runtime settings are unsafe."""
        values = config or {
            "ENVIRONMENT": cls.ENVIRONMENT,
            "TESTING": cls.TESTING,
            "SECRET_KEY": cls.SECRET_KEY,
            "DEBUG": cls.DEBUG,
            "HOST": cls.HOST,
            "ALLOW_REMOTE_BIND": cls.ALLOW_REMOTE_BIND,
            "CORS_ORIGINS": cls.CORS_ORIGINS,
        }

        if values.get("TESTING") or values.get("ENVIRONMENT") == "test":
            return

        environment = str(values.get("ENVIRONMENT", "development")).lower()
        if environment not in {"development", "production"}:
            raise RuntimeError("QSHIELD_ENV must be 'development', 'production', or 'test'")

        secret = values.get("SECRET_KEY")
        if not isinstance(secret, str) or len(secret) < 32:
            raise RuntimeError(
                "Set SECRET_KEY to a random value of at least 32 characters before starting Q-SHIELD. "
                "For example, generate one with Python secrets.token_urlsafe(48)."
            )

        if environment == "production" and values.get("DEBUG"):
            raise RuntimeError("Flask debug mode must be disabled in production")

        host = str(values.get("HOST", "127.0.0.1")).strip().lower()
        loopback_hosts = {"127.0.0.1", "::1", "localhost"}
        if host not in loopback_hosts and not values.get("ALLOW_REMOTE_BIND"):
            raise RuntimeError(
                "Q-SHIELD may bind only to loopback by default. Set QSHIELD_ALLOW_REMOTE_BIND=true "
                "only when remote network exposure is intentional and protected."
            )

        origins = values.get("CORS_ORIGINS") or ()
        if not origins or "*" in origins:
            raise RuntimeError("At least one exact, non-wildcard CORS origin is required")
        if environment == "production" and any(not str(origin).startswith("https://") for origin in origins):
            raise RuntimeError("Production CORS origins must use HTTPS")
