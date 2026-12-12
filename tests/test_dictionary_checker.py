"""Тесты проверки пароля по словарю."""

import pytest

from pwdchecker.dictionary_checker import DictionaryChecker


def test_exact_match() -> None:
    checker = DictionaryChecker({"password"})
    assert checker.check_exact("Password") is True
    assert checker.check_exact("other") is False


def test_leet_match() -> None:
    checker = DictionaryChecker({"password"})
    assert checker.check_leet("p@ssw0rd") is True
    assert checker.check_leet("p@ssw0rdX") is False


def test_leet_map() -> None:
    assert DictionaryChecker(set())._apply_leet_map("p@ssw0rd") == "password"


def test_invalid_dictionary() -> None:
    with pytest.raises(TypeError):
        DictionaryChecker(["password"])


def test_empty_password() -> None:
    with pytest.raises(ValueError):
        DictionaryChecker({"password"}).check_exact("")
