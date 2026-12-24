"""suite-backend-common: the shared FastAPI foundation every suite backend installs."""

__version__ = "0.2.1"
STANDARDS_VERSION = "0.1.11"

from .app import create_app, mount_spa
from .errors import (
    DependencyUnavailable,
    Forbidden,
    NotFound,
    SuiteError,
    error_page_response,
    error_response,
    render_error_page,
    wants_html,
)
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
    "error_page_response",
    "error_response",
    "mount_spa",
    "page_params",
    "render_error_page",
    "uuid7",
    "wants_html",
]
