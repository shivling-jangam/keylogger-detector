import json

from app.cli import main


def test_cli_runs_and_prints_summary(capsys):
    assert main([]) == 0
    out = capsys.readouterr().out
    assert "Processes:" in out and "cannot prove" in out


def test_cli_json_and_baseline_flow(tmp_path, capsys):
    base = tmp_path / "base.json"
    assert main(["--json", "--save-baseline", str(base)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["status"] == "completed" and base.exists()
    assert main(["--compare", str(base)]) == 0
    assert "Since baseline" in capsys.readouterr().out


def test_cli_errors(tmp_path, capsys):
    assert main(["--compare", str(tmp_path / "missing.json")]) == 1
    assert main(["--allowlist", str(tmp_path / "missing.json")]) == 1
    (tmp_path / "a.json").write_text("{bad")
    assert main(["--allowlist", str(tmp_path / "a.json")]) == 1
    (tmp_path / "ok.json").write_text('{"names": ["x"]}')
    assert main(["--allowlist", str(tmp_path / "ok.json")]) == 0
    assert "Traceback" not in capsys.readouterr().out
