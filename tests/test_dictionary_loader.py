"""Тесты загрузки и выгрузки словаря."""

from pathlib import Path
from unittest import mock

import pytest

from pwdchecker.dictionary_loader import DictionaryError, DictionaryLoader

DICT_PATH = Path("data/dictionaries/sample_weak_passwords.txt")


def test_load_returns_set() -> None:
    assert isinstance(DictionaryLoader(DICT_PATH).load(), set)


def test_load_missing_returns_empty(tmp_path: Path) -> None:
    assert DictionaryLoader(tmp_path / "none.txt").load() == set()


def test_load_directory_returns_empty(tmp_path: Path) -> None:
    assert DictionaryLoader(tmp_path).load() == set()


def test_export_sorts_and_deduplicates(tmp_path: Path) -> None:
    source = tmp_path / "dict.txt"
    source.write_text("Qwerty\nadmin\nadmin\n", encoding="utf-8")
    dest = tmp_path / "out" / "exported.txt"

    count = DictionaryLoader(source).export(dest)

    assert count == 2
    content = dest.read_text(encoding="utf-8").splitlines()
    assert content == ["admin", "qwerty"]


def test_export_to_directory_raises(tmp_path: Path) -> None:
    source = tmp_path / "dict.txt"
    source.write_text("admin\n", encoding="utf-8")
    target_dir = tmp_path / "dir"
    target_dir.mkdir()

    with pytest.raises(DictionaryError):
        DictionaryLoader(source).export(target_dir)


@pytest.mark.parametrize("bad", ["", "   "])
def test_empty_path(bad: str) -> None:
    with pytest.raises(ValueError):
        DictionaryLoader(bad)


def test_bad_path_type() -> None:
    with pytest.raises(TypeError):
        DictionaryLoader(123)


def test_export_error_hides_path(tmp_path: Path) -> None:
    source = tmp_path / "dict.txt"
    source.write_text("admin\n", encoding="utf-8")
    loader = DictionaryLoader(source)
    secret_dir = tmp_path / "secret"

    # Заглушка: имитируем ошибку диска при записи.
    error = OSError("disk full")
    with mock.patch("pathlib.Path.open", side_effect=error):
        with pytest.raises(DictionaryError) as exc:
            loader.export(secret_dir / "out.txt")

    # Путь не должен попадать в сообщение, которое видит пользователь.
    assert str(secret_dir) not in str(exc.value)
