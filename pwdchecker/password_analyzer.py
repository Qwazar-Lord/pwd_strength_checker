"""Фасад для полной проверки пароля."""

from pathlib import Path

from pwdchecker.complexity_evaluator import ComplexityEvaluator
from pwdchecker.dictionary_checker import DictionaryChecker
from pwdchecker.dictionary_loader import DictionaryLoader
from pwdchecker.entropy_calculator import EntropyCalculator
from pwdchecker.models import AnalysisResult
from pwdchecker.validators import validate_min_length, validate_password


class PasswordAnalyzer:
    """Фасад: объединяет оценки по словарю, энтропии и сложности."""

    def __init__(
        self,
        loader: DictionaryLoader,
        entropy: EntropyCalculator | None = None,
        complexity: ComplexityEvaluator | None = None,
    ) -> None:
        """Создаёт анализатор.

        :param loader: Загрузчик словаря.
        :param entropy: Калькулятор энтропии (по умолчанию новый).
        :param complexity: Оценщик сложности (по умолчанию новый).
        """
        self._loader = loader
        self._checker = DictionaryChecker(loader.load())
        self._entropy = entropy or EntropyCalculator()
        self._complexity = complexity or ComplexityEvaluator()

    def analyze(self, password: str) -> AnalysisResult:
        """Проводит полную проверку пароля и возвращает результат.

        :param password: Проверяемый пароль.
        :return: Объект AnalysisResult.
        :raises TypeError: Если пароль не строка.
        :raises ValueError: Если пароль пустой или слишком длинный.
        """
        validate_password(password)

        in_dictionary = self._checker.check_exact(password)
        is_leet_variant = self._checker.check_leet(password)
        entropy_bits = self._entropy.calculate(password)
        complexity = self._complexity.evaluate(password)

        result = AnalysisResult(
            password_length=len(password),
            entropy_bits=entropy_bits,
            in_dictionary=in_dictionary,
            is_leet_variant=is_leet_variant,
            complexity=complexity,
            verdict="",
        )
        result.verdict = self._make_verdict(result)
        return result

    def set_dictionary_path(self, path: Path) -> None:
        """Заменяет словарь и пересоздаёт проверяющий.

        :param path: Новый путь к файлу словаря.
        :raises TypeError: Если путь неверного типа.
        :raises ValueError: Если путь пустой.
        """
        self._loader = DictionaryLoader(path)
        self._checker = DictionaryChecker(self._loader.load())

    def set_min_length(self, min_length: int) -> None:
        """Задаёт минимальную длину надёжного пароля.

        :param min_length: Новая минимальная длина (4–128).
        :raises TypeError: Если значение не целое число.
        :raises ValueError: Если значение вне диапазона 4–128.
        """
        valid_length = validate_min_length(min_length)
        self._complexity = ComplexityEvaluator(valid_length)

    def _make_verdict(self, result: AnalysisResult) -> str:
        """Формирует интегральный вердикт: weak / medium / strong."""
        if result.in_dictionary or result.is_leet_variant:
            return "weak"
        if (
            result.password_length >= 12
            and result.entropy_bits >= 60
            and result.complexity.categories_used >= 3
        ):
            return "strong"
        if (
            result.password_length >= 8
            and result.entropy_bits >= 40
            and result.complexity.categories_used >= 2
        ):
            return "medium"
        return "weak"
