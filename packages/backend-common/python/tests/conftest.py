import pytest


@pytest.fixture
def settings(tmp_path, monkeypatch):
    for k in ("DATABASE_URL", "OIDC_CLIENT_SECRET", "SESSION_SECRET", "SERVICE_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    from suite_common import SuiteSettings

    return SuiteSettings(app_name="demo", app_version="1.2.3", public_url="https://demo.jpk.sh", env="test", data_dir=tmp_path)
