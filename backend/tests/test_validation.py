import pytest
from fastapi.testclient import TestClient

from agent.patches.sandbox import SandboxResult
from agent.patches.staging import StagingResult
from agent.patches.validator import PatchValidationResult
from backend.app.main import app
from backend.app.services import db

client = TestClient(app)
URL = "/api/jobs/j1/findings/F-1/validate"


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDITOR_DATA_DIR", str(tmp_path / "data"))


def seed(with_project=True):
    db.create_job("j1", "zip", "p.zip")
    db.update_job("j1", status="completed", progress=100)
    db.add_findings("j1", [{"finding_id": "F-1", "file_path": "a.py"}])
    if with_project:
        p = db.project_path("j1")
        p.mkdir(parents=True)
        (p / "a.py").write_text("x = 1\n")


def fake(monkeypatch, sandbox="passed", runnable=True):
    result = StagingResult(
        accepted=True,
        validation=PatchValidationResult(valid=True, applied=True, python_syntax_valid=True,
                                         updated_source="x = 2\n"),
        execution=SandboxResult(status=sandbox, exit_code=0),
        tests_runnable=runnable,
    )
    monkeypatch.setattr("backend.app.services.validation.validate_patch_in_project", lambda *a, **k: result)


def post(**body):
    return client.post(URL, json={"diff": "--- a/a.py\n+++ b/a.py\n", **body})


@pytest.mark.parametrize("sandbox,runnable,expected", [
    ("passed", True, "passed"),
    ("failed", True, "failed"),
    ("timeout", True, "timeout"),
    ("unavailable", True, "static_only"),
    ("failed", False, "tests_not_runnable"),
])
def test_status_mapping(monkeypatch, sandbox, runnable, expected):
    seed()
    fake(monkeypatch, sandbox, runnable)
    r = post()
    assert r.status_code == 200 and r.json()["status"] == expected


def test_result_is_stored_without_updated_source(monkeypatch):
    seed()
    fake(monkeypatch)
    post()
    stored = client.get("/api/jobs/j1/validations").json()
    assert stored["F-1"]["status"] == "passed"
    assert "updated_source" not in stored["F-1"]["validation"]


def test_errors(monkeypatch):
    seed(with_project=False)
    assert post().status_code == 409
    assert client.post(URL, json={}).status_code == 404
    assert client.post("/api/jobs/j1/findings/NOPE/validate", json={"diff": "x"}).status_code == 404
    assert client.post("/api/jobs/nope/findings/F-1/validate", json={"diff": "x"}).status_code == 404