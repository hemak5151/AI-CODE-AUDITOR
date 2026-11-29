from analysis_engine.security.rule_loader import RULES_DIR, load_deprecated_rules, load_taint_rules


def test_rules_are_found_from_the_package_location_not_the_working_directory(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)  # an unrelated working directory, as inside a container
    load_taint_rules.cache_clear()
    load_deprecated_rules.cache_clear()
    assert RULES_DIR.is_absolute() and (RULES_DIR / "taint.yaml").exists()
    assert "CWE-89" in load_taint_rules().cwes and load_deprecated_rules().languages["python"]
