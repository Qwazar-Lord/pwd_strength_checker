"""Тесты расчёта энтропии."""

import math

import pytest

from pwdchecker.entropy_calculator import EntropyCalculator


def test_entropy_lowercase() -> None:
    value = EntropyCalculator().calculate("abcdefgh")
    assert value == pytest.approx(8 * math.log2(26))


def test_entropy_mixed_greater() -> None:
    calc = EntropyCalculator()
    assert calc.calculate("Abc1!") > calc.calculate("abcde")


def test_entropy_no_known_alphabet() -> None:
    assert EntropyCalculator().calculate("пароль") == 0.0


def test_entropy_empty() -> None:
    with pytest.raises(ValueError):
        EntropyCalculator().calculate("")


def test_entropy_not_str() -> None:
    with pytest.raises(TypeError):
        EntropyCalculator().calculate(None)
