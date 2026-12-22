"""The base package works without its db and events extras (0.2.0): a compute node installs neither."""

import subprocess
import sys

BLOCKED = """
import sys
class Block:
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in {"sqlalchemy", "asyncpg", "nats"}:
            raise ModuleNotFoundError(f"No module named {name!r}")
sys.meta_path.insert(0, Block())
"""


def run(code: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-c", BLOCKED + code], capture_output=True, text=True, timeout=60, check=False)


def test_the_app_and_health_need_no_database_or_events_packages(tmp_path):
    done = run(f"""
from fastapi.testclient import TestClient
from suite_common import SuiteSettings, create_app
app = create_app(SuiteSettings(app_name="node", public_url="https://node.jpk.sh", env="test", data_dir={str(tmp_path)!r}))
assert TestClient(app).get("/health").status_code == 200
print("ok")
""")
    assert done.returncode == 0 and done.stdout.strip().splitlines()[-1] == "ok", done.stderr


def test_the_db_and_events_modules_name_the_extra_they_need():
    for module, extra in (
        ("suite_common.db", "suite-backend-common[db]"),
        ("suite_common.events", "suite-backend-common[events]"),
    ):
        done = run(f"import {module}")
        assert done.returncode != 0 and extra in done.stderr, done.stderr
