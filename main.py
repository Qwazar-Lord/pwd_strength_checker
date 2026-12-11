"""Точка входа: демонстрация работы модулей."""

import logging
from pathlib import Path

import src.report_builder as rb
from src.dictionary_loader import DictionaryLoader
from src.password_analyzer import PasswordAnalyzer
from src.ui import UserInterface

logging.basicConfig(
    filename="pwd_checker.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)


def main() -> None:
    """Создаёт зависимости и запускает консольный интерфейс."""
    dictionary = Path("data/dictionaries/sample_weak_passwords.txt")
    loader = DictionaryLoader(dictionary)
    analyzer = PasswordAnalyzer(loader)
    reporter = rb.ReportBuilder()
    UserInterface(analyzer, reporter).run()


if __name__ == "__main__":
    main()
