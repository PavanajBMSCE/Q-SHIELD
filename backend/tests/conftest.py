"""Set the explicit non-production test profile before application imports."""
import os

os.environ["QSHIELD_ENV"] = "test"
os.environ.pop("QSHIELD_DEBUG", None)
os.environ.pop("QSHIELD_ALLOW_REMOTE_BIND", None)
os.environ.pop("QSHIELD_HOST", None)
os.environ.pop("QSHIELD_CORS_ORIGINS", None)
