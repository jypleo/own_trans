from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


def test_compose_contract():
    compose = yaml.safe_load((ROOT / "compose.yaml").read_text())
    service = compose["services"]["own-trans"]
    assert service["ports"] == ["127.0.0.1:8080:8000"]
    assert "./config:/config:rw" in service["volumes"]
    assert service["read_only"] is True
    assert "ALL" in service["cap_drop"]
    assert set(service["cap_add"]) == {"CHOWN", "DAC_OVERRIDE", "SETUID", "SETGID"}


def test_ci_requires_tests_before_publish():
    # YAML 1.1 treats 'on' as a bool; only job content is inspected here.
    workflow = yaml.safe_load((ROOT / ".github/workflows/docker.yml").read_text())
    assert workflow["jobs"]["docker"]["needs"] == "test"
    steps = workflow["jobs"]["docker"]["steps"]
    smoke = next(i for i, step in enumerate(steps) if step.get("name", "").startswith("Smoke"))
    publish = next(i for i, step in enumerate(steps) if step.get("name") == "Publish verified image")
    assert publish > smoke
    assert steps[publish]["if"] == "github.event_name != 'pull_request'"
    assert steps[publish]["with"]["platforms"] == "linux/amd64"
    assert steps[publish]["with"]["push"] is True
    for step in steps:
        if "uses" in step:
            assert len(step["uses"].split("@")[1].split(" #")[0]) == 40


def test_git_and_docker_exclusions():
    ignored = (ROOT / ".gitignore").read_text().splitlines()
    assert all(item in ignored for item in (".env", "config/", "secrets/", ".venv/"))
    dockerignore = (ROOT / ".dockerignore").read_text()
    assert dockerignore.startswith("**\n")
    assert "!.env" not in dockerignore and "!config/" not in dockerignore
