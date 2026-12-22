"""suite-backend-common: the shared FastAPI foundation every suite backend installs."""

__version__ = "0.2.0"
STANDARDS_VERSION = "0.1.9"

from .app import create_app, mount_spa
from .errors import DependencyUnavailable, Forbidden, NotFound, SuiteError
from .health import Check, CheckResult
from .ids import uuid7
from .pagination import Page, PageParams, page_params
from .settings import SuiteSettings

__all__ = [
    "STANDARDS_VERSION",
    "Check",
    "CheckResult",
    "DependencyUnavailable",
    "Forbidden",
    "NotFound",
    "Page",
    "PageParams",
    "SuiteError",
    "SuiteSettings",
    "create_app",
    "mount_spa",
    "page_params",
    "uuid7",
]
