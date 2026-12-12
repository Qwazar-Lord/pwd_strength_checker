"""Точка входа пакета: журнал, зависимости и консольный интерфейс."""

import logging
from pathlib import Path

from pwdchecker.dictionary_loader import DictionaryLoader
from pwdchecker.password_analyzer import PasswordAnalyzer
from pwdchecker.report_builder import ReportBuilder
from pwdchecker.ui import UserInterface

DICTIONARY_PATH = Path("data/dictionaries/sample_weak_passwords.txt")


def main() -> None:
    """Настраивает журнал, собирает зависимости и запускает меню."""
    logging.basicConfig(
        filename="pwd_checker.log",
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    loader = DictionaryLoader(DICTIONARY_PATH)
    analyzer = PasswordAnalyzer(loader)
    reporter = ReportBuilder()
    UserInterface(analyzer, reporter).run()
