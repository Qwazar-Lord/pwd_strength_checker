"""Контроль целостности файлов по контрольной сумме SHA-256.

Контрольная сумма сохраняется рядом с файлом в файле <имя>.sha256.
При проверке используется hmac.compare_digest, чтобы сравнение
строк не зависело от времени и не раскрывало ожидаемое значение.
"""

import hashlib
import hmac
from pathlib import Path

from pwdchecker.validators import validate_path

CHUNK_SIZE = 65536


class IntegrityError(Exception):
    """Ошибка проверки целостности (безопасное сообщение)."""


class IntegrityChecker:
    """Считает и проверяет контрольную сумму файла SHA-256."""

    def __init__(self, path: str | Path) -> None:
        """Создаёт проверяющий для указанного файла.

        :param path: Путь к проверяемому файлу.
        :raises TypeError: Если путь неверного типа.
        :raises ValueError: Если путь пустой.
        """
        self._path = validate_path(path)

    @property
    def checksum_path(self) -> Path:
        """Возвращает путь к файлу контрольной суммы."""
        return self._path.with_name(self._path.name + ".sha256")

    def calculate(self) -> str:
        """Считает SHA-256 файла.

        Файл читается частями, поэтому большие словари не загружаются
        в память целиком.

        :return: Контрольная сумма в виде hex-строки.
        :raises IntegrityError: Если файл не найден или недоступен.
        """
        if not self._path.is_file():
            raise IntegrityError("Файл не найден")
        digest = hashlib.sha256()
        try:
            with self._path.open("rb") as file:
                for chunk in iter(
                    lambda: file.read(CHUNK_SIZE), b""
                ):
                    digest.update(chunk)
        except OSError:
            raise IntegrityError(
                "Не удалось прочитать файл"
            ) from None
        return digest.hexdigest()

    def save(self) -> Path:
        """Сохраняет контрольную сумму в файл <имя>.sha256.

        :return: Путь к созданному файлу контрольной суммы.
        :raises IntegrityError: Если не удалось прочитать файл или
            записать контрольную сумму.
        """
        checksum = self.calculate()
        try:
            self.checksum_path.write_text(
                f"{checksum}  {self._path.name}\n",
                encoding="utf-8",
            )
        except OSError:
            raise IntegrityError(
                "Не удалось сохранить контрольную сумму"
            ) from None
        return self.checksum_path

    def verify(self) -> bool:
        """Проверяет файл по сохранённой контрольной сумме.

        :return: True, если контрольные суммы совпадают.
        :raises IntegrityError: Если файл или контрольная сумма
            отсутствуют либо файл контрольной суммы повреждён.
        """
        if not self.checksum_path.is_file():
            raise IntegrityError("Контрольная сумма не найдена")
        try:
            content = self.checksum_path.read_text(encoding="utf-8")
            expected = content.split()[0]
        except (OSError, IndexError):
            raise IntegrityError(
                "Файл контрольной суммы повреждён"
            ) from None
        actual = self.calculate()
        return hmac.compare_digest(expected.lower(), actual)
