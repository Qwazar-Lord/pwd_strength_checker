"""Тесты оценки сложности пароля."""

import pytest

from pwdchecker.complexity_evaluator import ComplexityEvaluator


def test_all_categories() -> None:
    report = ComplexityEvaluator().evaluate("Abc1!")
    assert report.length == 5
    assert report.categories_used == 4
    assert report.is_long_enough is False


def test_long_enough_with_custom_min() -> None:
    report = ComplexityEvaluator(min_length=4).evaluate("Ab1!")
    assert report.is_long_enough is True


def test_invalid_min_length_type() -> None:
    with pytest.raises(TypeError):
        ComplexityEvaluator(min_length="12")


def test_invalid_min_length_value() -> None:
    with pytest.raises(ValueError):
        ComplexityEvaluator(min_length=1)


def test_bool_min_length_rejected() -> None:
    with pytest.raises(TypeError):
        ComplexityEvaluator(min_length=True)


def test_empty_password() -> None:
    with pytest.raises(ValueError):
        ComplexityEvaluator().evaluate("")
