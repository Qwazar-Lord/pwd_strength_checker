"""Тесты обработки строк: нормализация, валидация, разбор, отчёт."""

from unittest.mock import Mock

import pytest

from pwdchecker.strings import (
    build_report,
    check_login,
    is_valid_username,
    normalize_username,
    parse_log_line,
    parse_port,
)

EVENT = {
    "timestamp": "2025-01-01",
    "level": "INFO",
    "user": "alice",
    "message": "login_ok",
}


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("  Alice  ", "alice"),
        ("café", "café"),
        ("cafe\u0301", "café"),
        ("Straße", "strasse"),
        ("STRASSE", "strasse"),
        ("Ａlice", "alice"),
    ],
)
def test_normalize_username(raw: str, expected: str) -> None:
    assert normalize_username(raw) == expected


def test_normalize_username_nfd_equals_nfc() -> None:
    nfc = normalize_username("café")
    assert nfc == normalize_username("cafe\u0301")


def test_normalize_username_rejects_none() -> None:
    with pytest.raises(ValueError, match="must not be None"):
        normalize_username(None)


def test_normalize_username_rejects_non_string() -> None:
    with pytest.raises(TypeError, match="must be a string"):
        normalize_username(123)


@pytest.mark.parametrize(
    "username",
    ["abc", "Alice_01", "a-b_c", "x" * 32],
)
def test_valid_username(username: str) -> None:
    assert is_valid_username(username) is True


@pytest.mark.parametrize(
    "username",
    [
        "ab",
        "x" * 33,
        "",
        None,
        "алиса",
        "user😀",
        "user name",
        "user!",
        "user.name",
        " user",
        "user\n",
    ],
)
def test_invalid_username(username: str | None) -> None:
    assert is_valid_username(username) is False


def test_parse_log_line_ok() -> None:
    result = parse_log_line("2025-01-01 INFO alice login_ok")
    assert result == {
        "timestamp": "2025-01-01",
        "level": "INFO",
        "user": "alice",
        "message": "login_ok",
    }


def test_parse_log_line_keeps_spaces_in_message() -> None:
    result = parse_log_line(
        "2025-01-01 WARNING bob too many attempts"
    )
    assert result["message"] == "too many attempts"


@pytest.mark.parametrize(
    "line",
    [
        "2025-01-01 INFO",
        "2025-01-01",
        "",
        "2025-01-01 INFO alice ",
        "2025-01-01  INFO alice login_ok",
    ],
)
def test_parse_log_line_rejects_short(line: str) -> None:
    with pytest.raises(ValueError, match="at least 4 fields"):
        parse_log_line(line)


def test_parse_log_line_rejects_non_string() -> None:
    with pytest.raises(TypeError, match="must be a string"):
        parse_log_line(None)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("0", 0),
        ("22", 22),
        ("8080", 8080),
        ("65535", 65535),
        (" 443 ", 443),
    ],
)
def test_parse_port_ok(value: str, expected: int) -> None:
    assert parse_port(value) == expected


@pytest.mark.parametrize("value", ["abc", "", "3.14", "22 33"])
def test_parse_port_rejects_non_numeric(value: str) -> None:
    with pytest.raises(ValueError, match="must be an integer"):
        parse_port(value)


@pytest.mark.parametrize("value", ["-1", "65536", "100000"])
def test_parse_port_rejects_out_of_range(value: str) -> None:
    with pytest.raises(ValueError, match="between 0 and 65535"):
        parse_port(value)


def test_parse_port_rejects_none() -> None:
    with pytest.raises(ValueError, match="must be a string"):
        parse_port(None)


def test_build_report_empty() -> None:
    assert build_report([]) == ""


def test_build_report_single_event() -> None:
    assert build_report([EVENT]) == "2025-01-01 INFO alice login_ok\n"


def test_build_report_multiple_events() -> None:
    second = {
        "timestamp": "2025-01-01",
        "level": "INFO",
        "user": "alice",
        "message": "logout",
    }
    text = build_report([EVENT, second])
    assert text == (
        "2025-01-01 INFO alice login_ok\n"
        "2025-01-01 INFO alice logout\n"
    )


def test_build_report_does_not_change_events() -> None:
    events = [dict(EVENT)]
    build_report(events)
    assert events == [EVENT]


def test_build_report_rejects_non_list() -> None:
    with pytest.raises(TypeError, match="must be a list"):
        build_report("not a list")


def test_build_report_rejects_non_dict() -> None:
    with pytest.raises(TypeError, match="must be a dict"):
        build_report([42])


def test_build_report_rejects_missing_field() -> None:
    with pytest.raises(ValueError, match="missing field"):
        build_report([{"timestamp": "2025-01-01"}])


def test_check_login_calls_service_once() -> None:
    service = Mock()
    service.authenticate.return_value = True
    assert check_login("alice", service) is True
    service.authenticate.assert_called_once_with("alice")


def test_check_login_returns_false() -> None:
    service = Mock()
    service.authenticate.return_value = False
    assert check_login("bob", service) is False


def test_check_login_empty_user_skips_service() -> None:
    service = Mock()
    assert check_login("", service) is False
    service.authenticate.assert_not_called()


def test_check_login_non_string_skips_service() -> None:
    service = Mock()
    assert check_login(None, service) is False
    service.authenticate.assert_not_called()
