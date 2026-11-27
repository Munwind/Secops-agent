import os
import sys
import tempfile
from pathlib import Path

_tmp = tempfile.mkdtemp(prefix="secops-test-")
os.environ.update({
    "DATABASE_URL": os.getenv("TEST_DATABASE_URL") or f"sqlite:///{Path(_tmp, 'test.db').as_posix()}",
    "LLM_MODE": "fake",
    "SCHEDULER_ENABLED": "false",
    "SAMPLE_INCIDENT": "false",
    "TRIAL_ENABLED": "true",
    "SIMULATE_API_ENABLED": "true",
    "OPS_PASSWORD": "ops-test-pass",
    "SECRET_KEY": "test-secret",
    "WEB_DIST": str(Path(_tmp, "noweb")),
})
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402


@pytest.fixture(scope="session")
def client():
    from app.main import app

    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def _reset_limits():
    from app.security import rate_limiter

    rate_limiter.reset()
    yield


def trial(client):
    r = client.post("/api/auth/trial")
    assert r.status_code == 200, r.text
    tok = r.json()["token"]
    return tok, {"Authorization": f"Bearer {tok}"}, r.json()["workspace"]["id"]
