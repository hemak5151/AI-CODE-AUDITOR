import os
from pathlib import Path
from typing import Optional, Sequence

from agent.patches.sandbox import DockerSandboxRunner
from agent.patches.staging import validate_patch_in_project

DEFAULT_COMMAND = ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]


def build_runner() -> DockerSandboxRunner:
    """Sandbox settings come from environment variables."""
    return DockerSandboxRunner(
        image=os.environ.get("SANDBOX_IMAGE", "auditor-sandbox"),
        memory_limit=os.environ.get("SANDBOX_MEMORY", "512m"),
        cpu_limit=float(os.environ.get("SANDBOX_CPUS", "1.0")),
        timeout_seconds=int(os.environ.get("SANDBOX_TIMEOUT", "60")),
    )


def status_of(data: dict) -> str:
    sandbox = data.get("sandbox")
    if sandbox is None:
        return "static_failed" if not data.get("accepted") else "static_only"
    if sandbox["status"] == "unavailable":
        return "static_only"
    if not data.get("tests_runnable", True):
        return "tests_not_runnable"
    return sandbox["status"]  # passed, failed or timeout


def run_validation(project_dir: Path, diff_text: str, file_path: str,
                   command: Optional[Sequence[str]] = None) -> dict:
    result = validate_patch_in_project(project_dir, diff_text, file_path, build_runner(),
                                       command or DEFAULT_COMMAND)
    data = result.to_backend_dict()
    data["status"] = status_of(data)
    return data