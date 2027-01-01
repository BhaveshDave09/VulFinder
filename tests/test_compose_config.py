"""Structural validation of docker-compose.yml and Dockerfile references."""

from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent


def test_compose_has_required_services_healthchecks_and_volume() -> None:
    compose_path = REPO_ROOT / "docker-compose.yml"
    data = yaml.safe_load(compose_path.read_text(encoding="utf-8"))

    services = data["services"]
    for name in ("postgres", "redis", "backend", "frontend", "worker"):
        assert name in services, f"Missing service: {name}"
        assert "healthcheck" in services[name], f"Missing healthcheck on {name}"

    assert "postgres_data" in data["volumes"]
    assert any("postgres_data:" in vol for vol in services["postgres"]["volumes"])
