from typing import Dict, List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from backend.app.services import db
from backend.app.services.validation import run_validation

router = APIRouter(tags=["patch validation"])


class ValidateRequest(BaseModel):
    diff: Optional[str] = None
    file_path: Optional[str] = None
    command: Optional[List[str]] = None


@router.post("/jobs/{job_id}/findings/{finding_id}/validate")
def validate_patch(job_id: str, finding_id: str, body: Optional[ValidateRequest] = None):
    if db.get_job(job_id) is None:
        raise HTTPException(404, "Job not found")
    body = body or ValidateRequest()
    finding = next((f for f in db.get_findings(job_id) if f.get("finding_id") == finding_id), None)
    if finding is None:
        raise HTTPException(404, "Finding not found")
    if not body.diff:
        raise HTTPException(404, "No patch to validate for this finding")
    project = db.project_path(job_id)
    if not project.is_dir():
        raise HTTPException(409, "Project files are not kept for this job. Run a new analysis.")
    try:
        result = run_validation(project, body.diff, body.file_path or finding["file_path"], body.command)
    except (ValueError, OSError) as exc:
        raise HTTPException(422, str(exc)[:300])
    db.set_validation(job_id, finding_id, result)
    return result


@router.get("/jobs/{job_id}/validations")
def list_validations(job_id: str) -> Dict[str, dict]:
    if db.get_job(job_id) is None:
        raise HTTPException(404, "Job not found")
    return db.get_validations(job_id)