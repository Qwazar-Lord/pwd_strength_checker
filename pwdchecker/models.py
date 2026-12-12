"""Модели данных проекта."""

from dataclasses import dataclass

# Единые подписи вердиктов: используются и в консоли, и в JSON-отчёте,
# чтобы формулировки не расходились между модулями.
VERDICT_LABELS = {
    "weak": "СЛАБЫЙ",
    "medium": "СРЕДНИЙ",
    "strong": "НАДЁЖНЫЙ",
}


@dataclass
class ComplexityReport:
    """Результат оценки сложности пароля."""

    length: int
    categories_used: int
    is_long_enough: bool


@dataclass
class AnalysisResult:
    """Интегральный результат проверки пароля."""

    password_length: int
    entropy_bits: float
    in_dictionary: bool
    is_leet_variant: bool
    complexity: ComplexityReport
    verdict: str  # "weak" | "medium" | "strong"
