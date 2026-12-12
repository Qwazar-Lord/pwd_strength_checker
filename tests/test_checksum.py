"""Тесты контроля целостности файлов по SHA-256."""

import hashlib
from pathlib import Path

import pytest

from pwdchecker.checksum import IntegrityChecker, IntegrityError


def make_file(
    tmp_path: Path, content: bytes = b"password\n"
) -> Path:
    path = tmp_path / "dictionary.txt"
    path.write_bytes(content)
    return path


def test_calculate(tmp_path: Path) -> None:
    path = make_file(tmp_path)
    expected = hashlib.sha256(b"password\n").hexdigest()
    assert IntegrityChecker(path).calculate() == expected


def test_save_and_verify(tmp_path: Path) -> None:
    checker = IntegrityChecker(make_file(tmp_path))
    checksum = checker.save()
    assert checksum == checker.checksum_path
    assert checksum.exists()
    assert checksum.read_text(encoding="utf-8").startswith(
        checker.calculate()
    )
    assert checker.verify() is True


def test_verify_detects_change(tmp_path: Path) -> None:
    path = make_file(tmp_path)
    checker = IntegrityChecker(path)
    checker.save()
    path.write_bytes(b"changed\n")
    assert checker.verify() is False


def test_verify_without_checksum(tmp_path: Path) -> None:
    checker = IntegrityChecker(make_file(tmp_path))
    with pytest.raises(IntegrityError, match="не найдена"):
        checker.verify()


def test_verify_corrupted_checksum(tmp_path: Path) -> None:
    checker = IntegrityChecker(make_file(tmp_path))
    checker.checksum_path.write_text("   \n", encoding="utf-8")
    with pytest.raises(IntegrityError, match="повреждён"):
        checker.verify()


def test_missing_file(tmp_path: Path) -> None:
    checker = IntegrityChecker(tmp_path / "none.txt")
    with pytest.raises(IntegrityError, match="не найден"):
        checker.calculate()
    with pytest.raises(IntegrityError, match="не найден"):
        checker.save()


def test_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checker = IntegrityChecker(make_file(tmp_path))

    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("denied")

    monkeypatch.setattr(Path, "open", boom)
    with pytest.raises(IntegrityError, match="прочитать"):
        checker.calculate()


def test_write_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checker = IntegrityChecker(make_file(tmp_path))

    def boom(*args: object, **kwargs: object) -> None:
        raise OSError("denied")

    monkeypatch.setattr(Path, "write_text", boom)
    with pytest.raises(IntegrityError, match="сохранить"):
        checker.save()


def test_checksum_read_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checker = IntegrityChecker(make_file(tmp_path))
    checker.checksum_path.write_text("abc  file\n", encoding="utf-8")

    def boom(*args: object, **kwargs: object) -> str:
        raise OSError("denied")

    monkeypatch.setattr(Path, "read_text", boom)
    with pytest.raises(IntegrityError, match="повреждён"):
        checker.verify()


def test_invalid_path() -> None:
    with pytest.raises(ValueError, match="пустым"):
        IntegrityChecker("")
    with pytest.raises(TypeError, match="строкой"):
        IntegrityChecker(42)  # type: ignore[arg-type]
