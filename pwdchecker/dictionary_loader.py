"""Загрузка и выгрузка словаря паролей."""

import logging
from pathlib import Path

from pwdchecker.validators import validate_path

logger = logging.getLogger(__name__)


class DictionaryError(Exception):
    """Ошибка работы со словарём (безопасное сообщение)."""


class DictionaryLoader:
    """Загрузка словаря паролей из текстового файла."""

    def __init__(self, path: Path, encoding: str = "utf-8") -> None:
        """Создаёт загрузчик словаря.

        :param path: Путь к файлу словаря.
        :param encoding: Кодировка файла.
        :raises TypeError: Если путь неверного типа.
        :raises ValueError: Если путь пустой.
        """
        self._path = validate_path(path)
        self._encoding = encoding

    def load(self) -> set[str]:
        """Читает файл построчно и возвращает множество слов.

        Если файл не найден или недоступен для чтения, возвращается
        пустое множество: программа продолжает работу без словаря.

        :return: Множество слов в нижнем регистре.
        """
        if not self._path.exists():
            logger.warning("Файл словаря не найден: %s", self._path)
            return set()
        try:
            with self._path.open("r", encoding=self._encoding) as f:
                words = {
                    self._normalize(line)
                    for line in f
                    if line.strip()
                }
            return words
        except OSError:
            logger.error("Не удалось прочитать файл: %s", self._path)
            return set()

    def export(self, dest: Path) -> int:
        """Выгружает текущий словарь в указанный файл.

        Слова записываются по одному на строку в алфавитном порядке.
        Необходимые родительские каталоги создаются автоматически.

        :param dest: Путь к файлу для выгрузки.
        :return: Количество выгруженных слов.
        :raises TypeError: Если путь неверного типа.
        :raises ValueError: Если путь пустой.
        :raises DictionaryError: Если не удалось записать файл.
        """
        dest = validate_path(dest)
        words = sorted(self.load())
        try:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("w", encoding=self._encoding) as f:
                for word in words:
                    f.write(word + "\n")
        except OSError as exc:
            # Подробности пишем в журнал, пользователю показываем
            # безопасное сообщение без путей и стека вызовов.
            logger.error(
                "Не удалось записать словарь в %s: %s", dest, exc
            )
            raise DictionaryError("Не удалось сохранить файл") from None
        return len(words)

    def _normalize(self, word: str) -> str:
        """Приводит слово к нижнему регистру и обрезает пробелы."""
        return word.strip().lower()
