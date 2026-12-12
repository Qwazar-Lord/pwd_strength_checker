"""Тесты фасада анализа паролей."""

from pathlib import Path

import pytest

from pwdchecker.dictionary_loader import DictionaryLoader
from pwdchecker.password_analyzer import PasswordAnalyzer

DICT_PATH = Path("data/dictionaries/sample_weak_passwords.txt")


@pytest.fixture
def analyzer() -> PasswordAnalyzer:
    return PasswordAnalyzer(DictionaryLoader(DICT_PATH))


def test_analyzer_creates(analyzer: PasswordAnalyzer) -> None:
    assert analyzer is not None


def test_weak_dictionary_password(analyzer: PasswordAnalyzer) -> None:
    result = analyzer.analyze("password")
    assert result.in_dictionary is True
    assert result.verdict == "weak"


def test_leet_variant_is_weak(analyzer: PasswordAnalyzer) -> None:
    result = analyzer.analyze("p@ssw0rd")
    assert result.is_leet_variant is True
    assert result.verdict == "weak"


def test_medium_password(analyzer: PasswordAnalyzer) -> None:
    result = analyzer.analyze("Abcdefg1")
    assert result.verdict == "medium"


def test_strong_password(analyzer: PasswordAnalyzer) -> None:
    result = analyzer.analyze("Xk9#mQ2$vL7@pR4!")
    assert result.verdict == "strong"


def test_empty_password(analyzer: PasswordAnalyzer) -> None:
    with pytest.raises(ValueError):
        analyzer.analyze("")


def test_not_string(analyzer: PasswordAnalyzer) -> None:
    with pytest.raises(TypeError):
        analyzer.analyze(None)


def test_set_min_length(analyzer: PasswordAnalyzer) -> None:
    analyzer.set_min_length(4)
    assert analyzer.analyze("Zx9!").complexity.is_long_enough is True


def test_set_min_length_invalid(analyzer: PasswordAnalyzer) -> None:
    with pytest.raises(ValueError):
        analyzer.set_min_length(1)


def test_set_dictionary_path(
    analyzer: PasswordAnalyzer, tmp_path: Path
) -> None:
    path = tmp_path / "dict.txt"
    path.write_text("CustomPass\n", encoding="utf-8")

    analyzer.set_dictionary_path(path)

    assert analyzer.analyze("custompass").in_dictionary is True
