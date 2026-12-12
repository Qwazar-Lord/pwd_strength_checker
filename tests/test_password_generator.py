"""Тесты генератора паролей на основе модуля secrets."""

import pytest

from pwdchecker.password_generator import (
    DEFAULT_LENGTH,
    MAX_LENGTH,
    MIN_LENGTH,
    PasswordGenerator,
)


def test_default_length() -> None:
    generator = PasswordGenerator()
    password = generator.generate()
    assert len(password) == DEFAULT_LENGTH
    assert generator.length == DEFAULT_LENGTH


@pytest.mark.parametrize("length", [MIN_LENGTH, 12, MAX_LENGTH])
def test_generated_length(length: int) -> None:
    assert len(PasswordGenerator(length).generate()) == length


def test_all_categories_present() -> None:
    password = PasswordGenerator(32).generate()
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(not c.isalnum() for c in password)


def test_passwords_are_different() -> None:
    generator = PasswordGenerator(24)
    assert generator.generate() != generator.generate()


@pytest.mark.parametrize(
    "bad", [MIN_LENGTH - 1, MAX_LENGTH + 1, 0, -5]
)
def test_length_out_of_range(bad: int) -> None:
    with pytest.raises(ValueError, match="от 8 до 128"):
        PasswordGenerator(bad)


@pytest.mark.parametrize("bad", [True, False, 12.5, "16", None])
def test_length_wrong_type(bad: object) -> None:
    with pytest.raises(TypeError, match="целым числом"):
        PasswordGenerator(bad)  # type: ignore[arg-type]
