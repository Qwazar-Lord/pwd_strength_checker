"""Тесты общей валидации входных данных."""

from pathlib import Path

import pytest

from pwdchecker.validators import (
    validate_min_length,
    validate_password,
    validate_path,
)


def test_valid_password() -> None:
    assert validate_password("Abc123!") == "Abc123!"


def test_password_not_str() -> None:
    with pytest.raises(TypeError):
        validate_password(None)


@pytest.mark.parametrize("bad", ["", "x" * 1025])
def test_password_bad_value(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_password(bad)


def test_min_length_ok() -> None:
    assert validate_min_length(12) == 12


def test_min_length_not_int() -> None:
    with pytest.raises(TypeError):
        validate_min_length("12")


def test_min_length_bool() -> None:
    with pytest.raises(TypeError):
        validate_min_length(True)


@pytest.mark.parametrize("bad", [3, 129])
def test_min_length_out_of_range(bad: int) -> None:
    with pytest.raises(ValueError):
        validate_min_length(bad)


def test_path_from_string() -> None:
    assert validate_path("data/x.txt") == Path("data/x.txt")


def test_path_from_path() -> None:
    path = Path("data/x.txt")
    assert validate_path(path) == path


@pytest.mark.parametrize("bad", ["", "   "])
def test_path_empty(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_path(bad)


def test_path_bad_type() -> None:
    with pytest.raises(TypeError):
        validate_path(123)
