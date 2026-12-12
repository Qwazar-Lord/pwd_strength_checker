"""Оценка сложности пароля по длине и группам символов."""

from pwdchecker.models import ComplexityReport
from pwdchecker.validators import validate_min_length, validate_password


class ComplexityEvaluator:  # pylint: disable=too-few-public-methods
    """Оценка сложности пароля по длине и группам символов.

    У класса один публичный метод, поэтому предупреждение
    too-few-public-methods отключено осознанно.
    """

    def __init__(self, min_length: int = 12) -> None:
        """Создаёт оценщик сложности.

        :param min_length: Минимальная длина надёжного пароля (4–128).
        :raises TypeError: Если min_length не целое число.
        :raises ValueError: Если min_length вне диапазона 4–128.
        """
        self._min_length = validate_min_length(min_length)

    def evaluate(self, password: str) -> ComplexityReport:
        """Формирует отчёт о сложности пароля.

        :param password: Проверяемый пароль.
        :return: Объект ComplexityReport.
        :raises TypeError: Если пароль не строка.
        :raises ValueError: Если пароль пустой или слишком длинный.
        """
        validate_password(password)
        return ComplexityReport(
            length=len(password),
            categories_used=self._count_categories(password),
            is_long_enough=len(password) >= self._min_length,
        )

    def _count_categories(self, password: str) -> int:
        """Считает число использованных групп символов (от 0 до 4)."""
        cats = 0
        if any(c.islower() for c in password):
            cats += 1
        if any(c.isupper() for c in password):
            cats += 1
        if any(c.isdigit() for c in password):
            cats += 1
        if any(not c.isalnum() for c in password):
            cats += 1
        return cats
