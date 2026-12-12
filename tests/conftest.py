"""Общие фикстуры тестов ЛР8."""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest


@pytest.fixture
def sample_roles() -> dict[str, list[str]]:
    """Возвращает набор ролей для проверки разграничения доступа."""
    return {
        "admin": ["admin", "auditor"],
        "user": ["user"],
        "guest": [],
        "mixed": ["guest", "admin"],
    }


@pytest.fixture
def temp_config_file(tmp_path: Path) -> Iterator[Path]:
    """Создаёт временный JSON-файл и удаляет его после теста."""
    path = tmp_path / "access.json"
    path.write_text(
        json.dumps({"allowed_roles": ["admin", "user"]}),
        encoding="utf-8",
    )
    yield path
    if path.exists():
        path.unlink()
