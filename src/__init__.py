"""Пакет «Утилита для проверки паролей на надёжность».

Экспортирует ключевые классы проекта. Список публичных имён задаётся
через __all__, поэтому при ``from src import *`` импортируется только
то, что действительно является частью API пакета.
"""

from .checksum import IntegrityChecker, IntegrityError
from .complexity_evaluator import ComplexityEvaluator
from .dictionary_checker import DictionaryChecker
from .dictionary_loader import DictionaryError, DictionaryLoader
from .entropy_calculator import EntropyCalculator
from .models import AnalysisResult, ComplexityReport
from .password_analyzer import PasswordAnalyzer
from .password_generator import PasswordGenerator
from .report_builder import ReportBuilder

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
]
