import json
import os
import shutil
from pathlib import Path
from types import SimpleNamespace
import pytest

from analysis_engine.baselines.bandit_runner import normalize_bandit
from analysis_engine.baselines.common import (SCOPE_CWES, dedupe_by_location, parse_cwes, rel_path, stage_files)
from analysis_engine.baselines.run import run_baselines
from analysis_engine.baselines.semgrep_runner import normalize_semgrep, short_rule_id
from shared.schemas import Finding, RunLog

APP = ("import os\nfrom flask import request\n\n\ndef cmd():\n    os.system('ping ' + request.args['h'])\n")


@pytest.fixture
def stage(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text(APP)
    return tmp_path


def bandit_result(**kw):
    base = {"filename": "src/app.py", "line_number": 6, "line_range": [6], "test_id": "B605",
            "test_name": "start_process_with_a_shell", "issue_severity": "HIGH", "issue_confidence": "MEDIUM",
            "issue_cwe": {"id": 78, "link": "https://cwe.mitre.org/data/definitions/78.html"},
            "issue_text": "Starting a process with a shell, possible injection detected.",
            "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b605.html"}
    return {**base, **kw}


def semgrep_result(**kw):
    base = {"check_id": "home.me.cache.semgrep-rules.python.flask.security.injection.os-system-injection",
            "path": "{stage}/src/app.py", "start": {"line": 6, "col": 5}, "end": {"line": 6, "col": 40},
            "extra": {"message": "User data detected in os.system. You may be vulnerable to command injection.",
                      "severity": "ERROR", "lines": "requires login",
                      "metadata": {"category": "security", "confidence": "HIGH",
                                   "cwe": ["CWE-78: Improper Neutralization of Special Elements used in an OS Command"]}}}
    return {**base, **kw}


# ---------------------------------------------------------------- helpers
def test_parse_cwes():
    assert parse_cwes(["CWE-78: Improper Neutralization", "CWE-77: x", "CWE-78"]) == ["CWE-78", "CWE-77"]
    assert parse_cwes(89) == ["CWE-89"] and parse_cwes(0) == [] and parse_cwes(None) == []
    assert parse_cwes("CWE-502") == ["CWE-502"]


def test_rel_path_handles_windows_and_unix_styles(tmp_path):
    assert rel_path("C:\\Users\\hp\\Temp\\scan\\src\\app.py", "C:\\Users\\hp\\Temp\\scan") == "src/app.py"
    assert rel_path("c:/users/hp/temp/scan/src/app.py", "C:\\Users\\hp\\Temp\\scan") == "src/app.py"  # drive/case differences
    assert rel_path("./src/app.py", tmp_path) == "src/app.py" and rel_path(".\\src\\app.py", tmp_path) == "src/app.py"
    assert rel_path("src/app.py", tmp_path) == "src/app.py"


def test_staging_selects_files_and_disables_semgrep_default_ignores(tmp_path):
    root, dest = tmp_path / "repo", tmp_path / "scan"
    for rel, text in {"src/a.py": "x = 1\n", "tests/test_a.py": "y = 2\n", "web/app.js": "var z;\n",
                      "node_modules/dep/i.js": "var q;\n", "Main.java": "class A {}\n", "notes.txt": "hi\n"}.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    staged = stage_files(root, dest)
    assert [s.path for s in staged] == ["src/a.py", "tests/test_a.py", "web/app.js"]  # tests/ kept; java, txt, node_modules not
    assert (dest / ".semgrepignore").read_text() == ""  # empty file replaces Semgrep's default ignore list
    assert (dest / "tests" / "test_a.py").exists() and sum(s.lines for s in staged) == 3


# ---------------------------------------------------------------- normalization
def test_normalize_bandit_maps_fields_and_reads_evidence_from_the_source(stage):
    f = normalize_bandit({"results": [bandit_result()]}, stage)[0]
    assert isinstance(f, Finding)
    assert (f.cwe_id, f.severity.value, f.confidence, f.line_number, f.source) == ("CWE-78", "high", 0.6, 6, "baseline-bandit")
    assert f.message.startswith("[bandit B605] Starting a process with a shell")
    assert f.evidence == "os.system('ping ' + request.args['h'])" and f.file_path == "src/app.py"


def test_normalize_bandit_windows_paths_missing_cwe_and_multiline_range(stage):
    r = bandit_result(filename=str(stage).replace("/", "\\") + "\\src\\app.py", issue_cwe={"id": 0, "link": ""},
                      line_number=5, line_range=[5, 6], issue_severity="LOW", issue_confidence="HIGH")
    f = normalize_bandit({"results": [r]}, stage)[0]
    assert f.file_path == "src/app.py" and f.cwe_id is None
    assert (f.line_range.start, f.line_range.end) == (5, 6) and f.severity.value == "low" and f.confidence == 0.9


def test_normalize_semgrep_strips_machine_specific_rule_prefix(stage):
    r = semgrep_result(path=f"{stage}/src/app.py")
    f = normalize_semgrep({"results": [r]}, stage)[0]
    assert short_rule_id(r["check_id"]) == "python.flask.security.injection.os-system-injection"
    assert "[semgrep python.flask.security.injection.os-system-injection]" in f.message
    assert (f.cwe_id, f.severity.value, f.confidence, f.source) == ("CWE-78", "high", 0.9, "baseline-semgrep")
    assert f.evidence.startswith("os.system(")  # "requires login" is never used as evidence


def test_normalize_semgrep_filters_non_security_rules_keeps_multi_cwe_and_unknown_confidence(stage):
    noise = semgrep_result(extra={"message": "style", "severity": "WARNING",
                                  "metadata": {"category": "best-practice"}})
    multi = semgrep_result(path=f"{stage}/src/app.py", extra={
        "message": "Dynamic code.", "severity": "WARNING",
        "metadata": {"category": "security", "cwe": ["CWE-95: Eval Injection", "CWE-94: Code Injection"]}})
    out = normalize_semgrep({"results": [noise, multi]}, stage)
    assert len(out) == 1 and out[0].cwe_id == "CWE-95" and "Also tagged: CWE-94" in out[0].explanation
    assert out[0].confidence == 0.5 and out[0].severity.value == "medium"


def test_finding_ids_are_stable_and_validate_against_the_shared_schema(stage):
    a = normalize_bandit({"results": [bandit_result()]}, stage)[0]
    b = normalize_bandit({"results": [bandit_result()]}, stage)[0]
    assert a.finding_id == b.finding_id and a.finding_id.startswith("bandit-")
    Finding.model_validate(a.model_dump(mode="json"))


def test_dedupe_merges_rules_on_the_same_line_but_not_different_tools_or_cwes(stage):
    rows = [semgrep_result(path=f"{stage}/src/app.py", check_id=f"x.semgrep-rules.python.r{i}") for i in range(3)]
    rows[1]["extra"] = {**rows[1]["extra"], "severity": "INFO", "metadata": {**rows[1]["extra"]["metadata"], "confidence": "LOW"}}
    sem = normalize_semgrep({"results": rows}, stage)
    ban = normalize_bandit({"results": [bandit_result()]}, stage)
    assert len(sem) == 3
    merged = dedupe_by_location(sem + ban)
    assert [(f.source, f.line_number) for f in merged] == [("baseline-bandit", 6), ("baseline-semgrep", 6)]
    assert [f for f in merged if f.source == "baseline-semgrep"][0].severity.value == "high"


# ---------------------------------------------------------------- end to end (needs the real tools)
@pytest.mark.skipif(shutil.which("bandit") is None, reason="bandit not installed")
def test_bandit_end_to_end(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text(APP)
    (repo / "tests" / "test_app.py").write_text(APP)
    meta = run_baselines(str(repo), str(tmp_path / "out"), tools=("bandit",), repeat=2)
    b = meta["tools"]["bandit"]
    assert b["available"] and b["errors"] == [] and b["files_scanned"] == 2 and b["lines_scanned"] == 12
    assert len(b["runs"]) == 2 and b["median_seconds_total"] > 0
    rows = [json.loads(ln) for ln in (tmp_path / "out" / "c1_findings.jsonl").read_text().splitlines()]
    assert {r["file_path"] for r in rows} == {"app.py", "tests/test_app.py"}  # tests/ is scanned
    assert any(r["cwe_id"] == "CWE-78" and r["line_number"] == 6 for r in rows)
    for r in rows:
        Finding.model_validate(r)
    log = json.loads((tmp_path / "out" / "run_log.json").read_text())
    RunLog.model_validate(log[0])
    assert log[0]["model"].startswith("bandit ") and (tmp_path / "out" / "bandit_raw.json").exists()


def test_missing_tools_are_reported_not_fatal(tmp_path, monkeypatch):
    monkeypatch.setattr("analysis_engine.baselines.bandit_runner.find_tool", lambda name: None)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    meta = run_baselines(str(repo), str(tmp_path / "out"), tools=("bandit",))
    assert meta["tools"]["bandit"]["available"] is False and "pip install bandit" in meta["tools"]["bandit"]["errors"][0]
    assert (tmp_path / "out" / "c1_findings.jsonl").read_text() == ""


@pytest.mark.skipif(not os.environ.get("RUN_SEMGREP_E2E") or shutil.which("semgrep") is None,
                    reason="slow; set RUN_SEMGREP_E2E=1 and install semgrep")
def test_semgrep_end_to_end_with_pinned_rules(tmp_path):
    repo = tmp_path / "repo"
    (repo / "tests").mkdir(parents=True)
    (repo / "app.py").write_text(APP)
    (repo / "tests" / "test_app.py").write_text(APP)
    meta = run_baselines(str(repo), str(tmp_path / "out"), tools=("semgrep",),
                         rule_dirs=("python/flask/security", "python/lang/security"), cwes=list(SCOPE_CWES))
    s = meta["tools"]["semgrep"]
    assert s["available"] and s["errors"] == [] and s["rules_commit"] == s["rules_commit_pinned"]
    assert s["median_seconds_rule_loading"] is not None and s["median_seconds_scan"] is not None
    rows = [json.loads(ln) for ln in (tmp_path / "out" / "c1_findings.jsonl").read_text().splitlines()]
    assert {r["file_path"] for r in rows} == {"app.py", "tests/test_app.py"}
    assert all(r["cwe_id"] in SCOPE_CWES for r in rows) and any(r["cwe_id"] == "CWE-78" for r in rows)


# ---------------------------------------------------------------- tools in their own environment
def test_tool_location_can_be_set_with_an_environment_variable(tmp_path, monkeypatch):
    from analysis_engine.baselines.common import find_tool
    fake = tmp_path / "my tools" / "bandit.exe"
    fake.parent.mkdir()
    fake.write_text("")
    monkeypatch.setenv("BANDIT_CMD", f'"{fake}"')            # quoted path with a space, as on Windows
    assert find_tool("bandit") == [str(fake)]
    monkeypatch.setenv("BANDIT_CMD", str(tmp_path / "missing.exe"))
    assert find_tool("bandit") is None                        # a wrong path is "not installed", never a crash
    monkeypatch.delenv("BANDIT_CMD")
    assert find_tool("bandit") == (find_tool("bandit"))       # falls back to PATH / python -m


def test_a_wrong_tool_path_is_reported_in_the_results(tmp_path, monkeypatch):
    monkeypatch.setenv("BANDIT_CMD", str(tmp_path / "nope.exe"))
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("x = 1\n")
    meta = run_baselines(str(repo), str(tmp_path / "out"), tools=("bandit",))
    err = meta["tools"]["bandit"]["errors"][0]
    assert meta["tools"]["bandit"]["available"] is False and "BANDIT_CMD" in err


def test_a_tool_in_its_own_environment_gets_its_own_folder_first_on_path(monkeypatch, tmp_path):
    import subprocess
    from analysis_engine.baselines.common import run_command
    captured = {}

    class Done:
        returncode, stdout, stderr = 0, "", ""

    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: (captured.update(env=kw["env"]), Done())[1])
    exe = tmp_path / "tools" / "Scripts" / "semgrep.exe"
    run_command([str(exe), "--version"])
    assert captured["env"]["PATH"].split(os.pathsep)[0] == str(exe.parent)
    run_command(["semgrep", "--version"])  # a bare command name leaves PATH alone
    assert captured["env"]["PATH"].split(os.pathsep)[0] != str(exe.parent)

def test_semgrep_successful_scan_and_repeat(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    work = tmp_path / "work"
    work.mkdir()
    rules = tmp_path / "rules"
    rules.mkdir()
    calls = []

    monkeypatch.setattr(semgrep_runner, "find_tool", lambda name: ["semgrep"])
    monkeypatch.setattr(semgrep_runner, "tool_version", lambda prefix: "1.2.3")

    def fake_run_command(cmd):
        calls.append(cmd)
        output = Path(cmd[cmd.index("-o") + 1])
        output.write_text(json.dumps({
            "results": [],
            "time": {"profiling_times": {
                "config_time": 0.2,
                "core_time": 0.5
            }}
        }), encoding="utf-8")
        return 0, "", "", 1.0

    monkeypatch.setattr(semgrep_runner, "run_command", fake_run_command)

    result = semgrep_runner.run_semgrep(
        tmp_path, work, rules, repeat=2
    )

    assert result["available"] is True
    assert result["version"] == "1.2.3"
    assert len(calls) == 2
    assert len(result["runs"]) == 2
    assert result["runs"][0]["seconds_rule_loading"] == 0.2
    assert result["runs"][0]["seconds_scan"] == 0.5
    assert result["findings"] == []


def test_semgrep_scan_command_failure(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    work = tmp_path / "work"
    work.mkdir()

    monkeypatch.setattr(
        semgrep_runner, "find_tool", lambda name: ["semgrep"]
    )
    monkeypatch.setattr(
        semgrep_runner, "tool_version", lambda prefix: "1.2.3"
    )
    monkeypatch.setattr(
        semgrep_runner, "run_command",
        lambda cmd: (2, "", "simulated scan failure", 0.1)
    )

    result = semgrep_runner.run_semgrep(
        tmp_path, work, tmp_path, repeat=1
    )

    assert result["available"] is True
    assert result["returncode"] == 2
    assert result["findings"] == []
    assert any("simulated scan failure" in e for e in result["errors"])
def test_git_returns_commit_hash(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    monkeypatch.setattr(
        semgrep_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0, stdout="abc123\n", stderr=""
        )
    )

    result = semgrep_runner._git(["rev-parse", "HEAD"], tmp_path)
    assert result == "abc123"


def test_git_failure_raises_runtime_error(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    monkeypatch.setattr(
        semgrep_runner.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout="", stderr="git error"
        )
    )

    with pytest.raises(RuntimeError, match="git error"):
        semgrep_runner._git(["rev-parse", "HEAD"], tmp_path)


def test_fetch_semgrep_rules_uses_cached_commit(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    dest = tmp_path / "semgrep-rules"
    (dest / ".git").mkdir(parents=True)

    monkeypatch.setattr(
        semgrep_runner, "_git", lambda args, cwd: "abc123"
    )

    result = semgrep_runner.fetch_semgrep_rules(
        tmp_path, commit="abc123"
    )

    assert result == dest


def test_fetch_semgrep_rules_downloads_and_checks_out_commit(
    tmp_path, monkeypatch
):
    from analysis_engine.baselines import semgrep_runner

    calls = []

    def fake_git(args, cwd):
        calls.append(args)

        if args == ["init", "-q"]:
            (cwd / ".git").mkdir()

        if args == ["rev-parse", "HEAD"]:
            return "abc123"

        return ""

    monkeypatch.setattr(semgrep_runner, "_git", fake_git)

    result = semgrep_runner.fetch_semgrep_rules(
        tmp_path, commit="abc123"
    )

    assert result == tmp_path / "semgrep-rules"
    assert ["init", "-q"] in calls
    assert any(args[0] == "fetch" for args in calls)
    assert ["checkout", "-q", "FETCH_HEAD"] in calls


def test_fetch_semgrep_rules_rejects_wrong_commit(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    def fake_git(args, cwd):
        if args == ["init", "-q"]:
            (cwd / ".git").mkdir()

        if args == ["rev-parse", "HEAD"]:
            return "wrong123"

        return ""

    monkeypatch.setattr(semgrep_runner, "_git", fake_git)

    with pytest.raises(RuntimeError, match="expected abc123"):
        semgrep_runner.fetch_semgrep_rules(
            tmp_path, commit="abc123"
        )


def test_rules_commit_returns_none_on_git_error(tmp_path, monkeypatch):
    from analysis_engine.baselines import semgrep_runner

    def fake_git(args, cwd):
        raise RuntimeError("git unavailable")

    monkeypatch.setattr(semgrep_runner, "_git", fake_git)

    assert semgrep_runner.rules_commit(tmp_path) is None
def test_run_baselines_success_filters_cwes_and_writes_outputs(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace
    from analysis_engine.baselines import run as baseline_run

    class FakeFinding:
        def __init__(self, cwe, name):
            self.cwe_id = cwe
            self.file_path = "sample.py"
            self.line_number = 5
            self.source = "bandit"
            self.finding_id = name

        def model_dump(self, mode="json"):
            return {
                "cwe_id": self.cwe_id,
                "file_path": self.file_path,
                "line_number": self.line_number,
                "source": self.source,
                "finding_id": self.finding_id,
            }

    finding_89 = FakeFinding("CWE-89", "finding-89")
    finding_78 = FakeFinding("CWE-78", "finding-78")

    monkeypatch.setattr(
        baseline_run,
        "stage_files",
        lambda root, stage: [
            SimpleNamespace(path="sample.py", language="python", lines=10)
        ],
    )

    monkeypatch.setattr(
        baseline_run,
        "run_bandit",
        lambda stage, work, repeat: {
            "available": True,
            "version": "1.8",
            "command": ["bandit"],
            "returncode": 0,
            "errors": [],
            "runs": [{
                "seconds_total": 1.0,
                "seconds_scan": 0.8,
                "seconds_rule_loading": None,
            }],
            "findings": [finding_89, finding_78],
            "raw": None,
        },
    )

    monkeypatch.setattr(
        baseline_run,
        "run_semgrep",
        lambda *args: {
            "available": True,
            "version": "1.2",
            "command": ["semgrep"],
            "returncode": 0,
            "errors": [],
            "runs": [{
                "seconds_total": 2.0,
                "seconds_scan": 1.5,
                "seconds_rule_loading": 0.2,
            }],
            "findings": [],
            "raw": None,
        },
    )

    monkeypatch.setattr(
        baseline_run, "rules_commit", lambda rules: "abc123456789"
    )
    monkeypatch.setattr(baseline_run, "_repo_commit", lambda: None)

    out = tmp_path / "output"

    meta = baseline_run.run_baselines(
        str(tmp_path),
        str(out),
        tools=("bandit", "semgrep"),
        rules_dir=str(tmp_path / "rules"),
        cwes=["CWE-89"],
    )

    assert meta["findings_total"] == 1
    assert meta["filtered_to"] == ["CWE-89"]
    assert meta["tools"]["bandit"]["available"] is True
    assert meta["tools"]["semgrep"]["rules_commit"] == "abc123456789"
    assert (out / "c1_findings.jsonl").exists()
    assert (out / "baseline_meta.json").exists()
    assert (out / "run_log.json").exists()

    findings = [
        json.loads(line)
        for line in (out / "c1_findings.jsonl").read_text().splitlines()
    ]
    assert len(findings) == 1
    assert findings[0]["cwe_id"] == "CWE-89"


def test_run_baselines_handles_unavailable_tools(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from analysis_engine.baselines import run as baseline_run

    monkeypatch.setattr(
        baseline_run,
        "stage_files",
        lambda root, stage: [
            SimpleNamespace(path="sample.py", language="python", lines=5)
        ],
    )

    monkeypatch.setattr(
        baseline_run,
        "run_bandit",
        lambda *args: {
            "available": False,
            "errors": ["Bandit not installed"],
        },
    )

    def fail_fetch():
        raise RuntimeError("Rules download failed")

    monkeypatch.setattr(
        baseline_run, "fetch_semgrep_rules", fail_fetch
    )

    out = tmp_path / "unavailable_output"

    meta = baseline_run.run_baselines(
        str(tmp_path),
        str(out),
        tools=("bandit", "semgrep"),
    )

    assert meta["tools"]["bandit"]["available"] is False
    assert meta["tools"]["semgrep"]["available"] is False
    assert "Bandit not installed" in meta["tools"]["bandit"]["errors"]
    assert "Rules download failed" in meta["tools"]["semgrep"]["errors"]
    assert meta["findings_total"] == 0
    assert (out / "baseline_meta.json").exists()
    assert (out / "run_log.json").exists()
def test_run_baselines_zip_and_git_inputs_cleanup(tmp_path, monkeypatch):
    from analysis_engine.baselines import run as baseline_run

    extracted = tmp_path / "extracted"
    cleaned = []

    monkeypatch.setattr(baseline_run, "from_zip", lambda target: extracted)
    monkeypatch.setattr(baseline_run, "from_git", lambda target: extracted)
    monkeypatch.setattr(baseline_run, "cleanup", lambda path: cleaned.append(path))
    monkeypatch.setattr(baseline_run, "stage_files", lambda root, stage: [])

    for target in ("project.zip", "https://example.com/project.git"):
        baseline_run.run_baselines(
            target, str(tmp_path / "out"), tools=()
        )

    assert cleaned == [extracted, extracted]


def test_run_baselines_copies_semgrep_raw_output(tmp_path, monkeypatch):
    from analysis_engine.baselines import run as baseline_run

    def fake_semgrep(stage, work, rules, rule_dirs, repeat, jobs):
        (work / "semgrep_raw.json").write_text('{"results": []}')
        return {
            "available": True,
            "version": "1.2.3",
            "command": ["semgrep"],
            "returncode": 0,
            "errors": [],
            "findings": [],
            "runs": [{
                "seconds_total": 1.0,
                "seconds_scan": 0.5,
                "seconds_rule_loading": 0.5,
            }],
            "raw": "semgrep_raw.json",
        }

    monkeypatch.setattr(baseline_run, "stage_files", lambda root, stage: [])
    monkeypatch.setattr(baseline_run, "run_semgrep", fake_semgrep)
    monkeypatch.setattr(baseline_run, "rules_commit", lambda rules: "abc123")
    monkeypatch.setattr(baseline_run, "_repo_commit", lambda: None)

    out = tmp_path / "out"
    baseline_run.run_baselines(
        str(tmp_path), str(out),
        tools=("semgrep",),
        rules_dir=str(tmp_path / "rules"),
    )

    assert (out / "semgrep_raw.json").read_text() == '{"results": []}'


def test_tool_summary_zero_loc_returns_none_for_per_loc_metrics():
    from analysis_engine.baselines.run import _tool_summary

    result = {
        "version": "1.2.3",
        "command": ["bandit"],
        "returncode": 0,
        "errors": [],
        "findings": [],
        "runs": [{
            "seconds_total": 2.0,
            "seconds_scan": 1.0,
            "seconds_rule_loading": 1.0,
        }],
    }

    summary = _tool_summary(result, loc=0, files=0, in_scope=0)

    assert summary["available"] is True
    assert summary["seconds_per_1000_loc_total"] is None
    assert summary["seconds_per_1000_loc_scan"] is None


def test_main_parses_arguments_and_prints_summary(monkeypatch, capsys):
    import sys
    from analysis_engine.baselines import run as baseline_run

    captured = {}

    def fake_run(*args):
        captured["args"] = args
        return {
            "files": ["sample.py"],
            "lines_by_language": {"python": 10, "javascript": 0},
            "tools": {
                "bandit": {
                    "available": False,
                    "errors": ["Bandit unavailable"],
                },
                "semgrep": {
                    "available": True,
                    "version": "1.2.3",
                    "findings_total": 2,
                    "findings_in_scope": 1,
                    "median_seconds_total": 1.0,
                    "median_seconds_rule_loading": 0.2,
                    "median_seconds_scan": 0.8,
                    "seconds_per_1000_loc_scan": 80.0,
                    "errors": ["Sample warning"],
                },
            },
        }

    monkeypatch.setattr(baseline_run, "run_baselines", fake_run)
    monkeypatch.setattr(
        sys, "argv",
        [
            "baselines", "samples",
            "--out", "test_out",
            "--tools", "bandit,,semgrep",
            "--cwes", "89,78",
        ],
    )

    baseline_run.main()

    output = capsys.readouterr().out
    assert captured["args"][0] == "samples"
    assert captured["args"][1] == "test_out"
    assert captured["args"][2] == ("bandit", "semgrep")
    assert captured["args"][-1] == ["CWE-89", "CWE-78"]
    assert "NOT RUN" in output
    assert "Sample warning" in output
    assert "Written to test_out/" in output


