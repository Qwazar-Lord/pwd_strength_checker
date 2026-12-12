"""Тесты списков ролей, allowlist, конфигурации и буфера аудита."""

import json
from pathlib import Path

import pytest

from pwdchecker.access import (
    AuditBuffer,
    filter_allowed,
    has_access,
    load_access_config,
)


@pytest.mark.parametrize(
    "user, allowed, expected",
    [
        (["admin"], ["admin", "user"], True),
        (["guest", "admin"], ["admin"], True),
        (["auditor"], ["auditor", "user"], True),
        (["guest"], ["admin", "user"], False),
        ([], ["admin"], False),
        (["admin"], [], False),
        ([], [], False),
        (["guest", "user"], ["admin", "auditor"], False),
    ],
)
def test_has_access(
    user: list[str], allowed: list[str], expected: bool
) -> None:
    assert has_access(user, allowed) is expected


def test_has_access_with_sample_roles(
    sample_roles: dict[str, list[str]],
) -> None:
    assert has_access(sample_roles["mixed"], sample_roles["admin"])
    assert not has_access(
        sample_roles["guest"], sample_roles["admin"]
    )


def test_has_access_does_not_change_lists() -> None:
    user = ["guest", "admin"]
    allowed = ["admin", "user"]
    has_access(user, allowed)
    assert user == ["guest", "admin"]
    assert allowed == ["admin", "user"]


@pytest.mark.parametrize(
    "user, allowed",
    [
        (None, ["admin"]),
        (["admin"], None),
        ("admin", ["admin"]),
    ],
)
def test_has_access_rejects_non_list(
    user: object, allowed: object
) -> None:
    with pytest.raises(TypeError, match="must be lists"):
        has_access(user, allowed)


def test_filter_allowed_returns_new_list() -> None:
    original = ["a", "b", "c", "d"]
    result = filter_allowed(original, ["a", "c", "z"])
    assert result == ["a", "c"]
    assert result is not original
    assert original == ["a", "b", "c", "d"]


def test_filter_allowed_keeps_source_order() -> None:
    result = filter_allowed(["c", "a", "b"], ["a", "b", "c"])
    assert result == ["c", "a", "b"]


def test_filter_allowed_empty() -> None:
    assert filter_allowed([], ["admin"]) == []


def test_filter_allowed_no_matches() -> None:
    assert filter_allowed(["guest"], ["admin"]) == []


@pytest.mark.parametrize(
    "items, allowlist",
    [
        ("admin", ["admin"]),
        (["admin"], "admin"),
        (None, ["admin"]),
    ],
)
def test_filter_allowed_rejects_non_list(
    items: object, allowlist: object
) -> None:
    with pytest.raises(TypeError, match="must be lists"):
        filter_allowed(items, allowlist)


def test_load_access_config(temp_config_file: Path) -> None:
    assert load_access_config(temp_config_file) == ["admin", "user"]


def test_load_access_config_accepts_string_path(
    temp_config_file: Path,
) -> None:
    assert load_access_config(str(temp_config_file)) == [
        "admin",
        "user",
    ]


def test_load_access_config_missing_file(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="cannot read access config"):
        load_access_config(tmp_path / "missing.json")


def test_load_access_config_invalid_json(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot read access config"):
        load_access_config(path)


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"allowed_roles": "admin"},
        {"allowed_roles": ["admin", 1]},
        [],
    ],
)
def test_load_access_config_invalid_schema(
    tmp_path: Path, payload: object
) -> None:
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match="allowed_roles"):
        load_access_config(path)


def test_load_access_config_rejects_non_path() -> None:
    with pytest.raises(TypeError, match="path must be"):
        load_access_config(42)


def test_buffer_starts_empty() -> None:
    buffer = AuditBuffer()
    assert len(buffer) == 0
    assert buffer.get_last(10) == []


def test_add_event_and_count() -> None:
    buffer = AuditBuffer()
    buffer.add_event({"level": "INFO"})
    buffer.add_event({"level": "WARNING"})
    buffer.add_event({"level": "INFO"})
    assert len(buffer) == 3
    assert buffer.count_events("INFO") == 2
    assert buffer.count_events("WARNING") == 1
    assert buffer.count_events("ERROR") == 0


def test_add_event_copies_dictionary() -> None:
    buffer = AuditBuffer()
    event = {"level": "INFO"}
    buffer.add_event(event)
    event["level"] = "ERROR"
    assert buffer.count_events("INFO") == 1


def test_get_last_returns_slice() -> None:
    buffer = AuditBuffer()
    for index in range(5):
        buffer.add_event({"level": "INFO", "message": str(index)})
    last = buffer.get_last(2)
    assert [item["message"] for item in last] == ["3", "4"]


def test_get_last_more_than_size() -> None:
    buffer = AuditBuffer()
    buffer.add_event({"level": "INFO"})
    assert len(buffer.get_last(10)) == 1


@pytest.mark.parametrize("n", [0, -1])
def test_get_last_non_positive(n: int) -> None:
    buffer = AuditBuffer()
    buffer.add_event({"level": "INFO"})
    assert buffer.get_last(n) == []


def test_flush_returns_events_and_clears() -> None:
    buffer = AuditBuffer()
    buffer.add_event({"level": "INFO"})
    buffer.add_event({"level": "WARNING"})
    events = buffer.flush()
    assert events == [{"level": "INFO"}, {"level": "WARNING"}]
    assert len(buffer) == 0


def test_flush_returns_new_list() -> None:
    buffer = AuditBuffer()
    buffer.add_event({"level": "INFO"})
    events = buffer.flush()
    events.append({"level": "ERROR"})
    assert len(buffer) == 0


def test_buffers_are_isolated() -> None:
    first = AuditBuffer()
    second = AuditBuffer()
    first.add_event({"level": "INFO"})
    assert len(first) == 1
    assert len(second) == 0


def test_add_event_rejects_non_dict() -> None:
    buffer = AuditBuffer()
    with pytest.raises(TypeError, match="must be a dict"):
        buffer.add_event("event")


@pytest.mark.parametrize("n", ["2", None, 1.5, True])
def test_get_last_rejects_non_int(n: object) -> None:
    buffer = AuditBuffer()
    with pytest.raises(TypeError, match="integer"):
        buffer.get_last(n)
