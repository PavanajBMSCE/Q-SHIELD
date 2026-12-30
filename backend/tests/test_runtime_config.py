import pytest

from config import Config, DEFAULT_CORS_ORIGINS, parse_cors_origins
from app import app


def _runtime(**overrides):
    values = {
        "ENVIRONMENT": "development",
        "TESTING": False,
        "SECRET_KEY": "x" * 48,
        "DEBUG": False,
        "HOST": "127.0.0.1",
        "ALLOW_REMOTE_BIND": False,
        "CORS_ORIGINS": DEFAULT_CORS_ORIGINS,
    }
    values.update(overrides)
    return values


def test_default_cors_origins_are_exact_local_origins():
    origins = parse_cors_origins(None)
    assert origins == DEFAULT_CORS_ORIGINS
    assert "*" not in origins
    assert "http://127.0.0.1:5173" in origins
    assert "http://localhost:5173" in origins


def test_custom_cors_origins_are_normalized_and_deduplicated():
    assert parse_cors_origins("http://localhost:5173/, http://localhost:5173") == (
        "http://localhost:5173",
    )


@pytest.mark.parametrize("value", ["*", "http://example.com/path", "ftp://localhost:5173", "https://user:pass@example.com"])
def test_cors_parser_rejects_wildcard_or_non_origin_entries(value):
    with pytest.raises(ValueError):
        parse_cors_origins(value)


def test_runtime_requires_a_random_environment_secret_key():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        Config.validate_runtime(_runtime(SECRET_KEY=None))


def test_runtime_rejects_short_secret_key():
    with pytest.raises(RuntimeError, match="SECRET_KEY"):
        Config.validate_runtime(_runtime(SECRET_KEY="too-short"))


def test_development_runtime_accepts_valid_secret_and_loopback():
    Config.validate_runtime(_runtime())


def test_production_rejects_debug_mode():
    with pytest.raises(RuntimeError, match="debug mode"):
        Config.validate_runtime(_runtime(ENVIRONMENT="production", DEBUG=True,
                                         CORS_ORIGINS=("https://qshield.example",)))


def test_production_requires_https_cors_origins():
    with pytest.raises(RuntimeError, match="HTTPS"):
        Config.validate_runtime(_runtime(ENVIRONMENT="production",
                                         CORS_ORIGINS=("http://127.0.0.1:5173",)))


def test_non_loopback_binding_requires_explicit_opt_in():
    with pytest.raises(RuntimeError, match="loopback"):
        Config.validate_runtime(_runtime(HOST="0.0.0.0"))


def test_remote_binding_can_be_explicitly_enabled():
    Config.validate_runtime(_runtime(HOST="0.0.0.0", ALLOW_REMOTE_BIND=True))


def test_test_profile_skips_runtime_secret_requirement():
    Config.validate_runtime(_runtime(ENVIRONMENT="test", TESTING=True, SECRET_KEY=None))


def test_api_cors_allows_configured_vite_origin():
    client = app.test_client()
    response = client.options(
        "/api/health",
        headers={
            "Origin": "http://127.0.0.1:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:5173"
    assert response.headers.get("Access-Control-Allow-Credentials") is None


def test_api_cors_rejects_unlisted_origin():
    client = app.test_client()
    response = client.options(
        "/api/health",
        headers={
            "Origin": "https://untrusted.example",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert response.headers.get("Access-Control-Allow-Origin") is None


def test_security_headers_are_present():
    response = app.test_client().get("/api/health")
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("Referrer-Policy") == "no-referrer"
