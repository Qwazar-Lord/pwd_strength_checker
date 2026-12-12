"""Пакет «Утилита для проверки паролей на надёжность».

Экспортирует ключевые классы проекта. Список публичных имён задаётся
через __all__, поэтому при ``from pwdchecker import *``
импортируется только то, что действительно является частью API пакета.
"""

from .access import (
    AuditBuffer,
    filter_allowed,
    has_access,
    load_access_config,
)
from .checksum import IntegrityChecker, IntegrityError
from .cli import main
from .complexity_evaluator import ComplexityEvaluator
from .dictionary_checker import DictionaryChecker
from .dictionary_loader import DictionaryError, DictionaryLoader
from .entropy_calculator import EntropyCalculator
from .models import AnalysisResult, ComplexityReport
from .password_analyzer import PasswordAnalyzer
from .password_generator import PasswordGenerator
from .report_builder import ReportBuilder
from .strings import (
    build_report,
    check_login,
    is_valid_username,
    normalize_username,
    parse_log_line,
    parse_port,
)

__version__ = "1.1.0"

__all__ = [
    "AnalysisResult",
    "ComplexityReport",
    "DictionaryError",
    "DictionaryLoader",
    "DictionaryChecker",
    "EntropyCalculator",
    "ComplexityEvaluator",
    "IntegrityChecker",
    "IntegrityError",
    "PasswordAnalyzer",
    "PasswordGenerator",
    "ReportBuilder",
    "AuditBuffer",
    "build_report",
    "check_login",
    "filter_allowed",
    "has_access",
    "is_valid_username",
    "load_access_config",
    "normalize_username",
    "parse_log_line",
    "parse_port",
    "main",
]
