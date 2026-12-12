"""Демонстрация работы всех модулей утилиты проверки паролей.

Запуск из корня проекта:

    python demo_modules.py

Скрипт по очереди вызывает каждый модуль и печатает результат,
чтобы можно было убедиться, что модули работают по отдельности.
"""

from pathlib import Path

from pwdchecker.checksum import IntegrityChecker
from pwdchecker.complexity_evaluator import ComplexityEvaluator
from pwdchecker.dictionary_checker import DictionaryChecker
from pwdchecker.dictionary_loader import DictionaryLoader
from pwdchecker.entropy_calculator import EntropyCalculator
from pwdchecker.models import VERDICT_LABELS
from pwdchecker.password_analyzer import PasswordAnalyzer
from pwdchecker.password_generator import PasswordGenerator
from pwdchecker.report_builder import ReportBuilder
from pwdchecker.validators import (
    validate_min_length,
    validate_password,
    validate_path,
)

DICT_PATH = Path("data/dictionaries/sample_weak_passwords.txt")
STRONG_PASSWORD = "Xk9#mQ2$vL7@pR4!"


def section(title: str) -> None:
    """Печатает заголовок раздела демонстрации."""
    print("\n" + "=" * 60)
    print(title)
    print("=" * 60)


def main() -> None:
    """Запускает демонстрацию всех модулей проекта."""
    section("1. validators — проверка входных данных")
    print("validate_password:", validate_password(STRONG_PASSWORD))
    print("validate_min_length:", validate_min_length(12))
    print(
        "validate_path:",
        validate_path("data/dictionaries/sample_weak_passwords.txt"),
    )
    try:
        validate_password("")
    except ValueError as exc:
        print("Ожидаемая ошибка:", exc)

    section("2. dictionary_loader — загрузка словаря")
    loader = DictionaryLoader(DICT_PATH)
    words = loader.load()
    print("Слов в словаре:", len(words))
    print("Примеры:", ", ".join(sorted(words)[:5]))

    section("3. dictionary_checker — проверка по словарю")
    checker = DictionaryChecker(words)
    print("password в словаре:", checker.check_exact("password"))
    print("p@ssw0rd (leet-вариант):", checker.check_leet("p@ssw0rd"))

    section("4. entropy_calculator — расчёт энтропии")
    calculator = EntropyCalculator()
    for password in ("qwerty", "Abc123!", STRONG_PASSWORD):
        entropy = calculator.calculate(password)
        print(f"{password!r}: {entropy:.2f} бит")

    section("5. complexity_evaluator — оценка сложности")
    complexity = ComplexityEvaluator().evaluate(STRONG_PASSWORD)
    print("Длина:", complexity.length)
    print("Групп символов:", complexity.categories_used)
    print("Длина достаточная:", complexity.is_long_enough)

    section("6. password_analyzer — итоговый вердикт")
    analyzer = PasswordAnalyzer(loader)
    for password in ("password", "Abcdefg1", STRONG_PASSWORD):
        result = analyzer.analyze(password)
        print(
            f"{password!r}: {VERDICT_LABELS[result.verdict]}, "
            f"энтропия {result.entropy_bits:.2f} бит"
        )

    section("7. password_generator — генерация на secrets")
    generator = PasswordGenerator(16)
    generated = generator.generate()
    generated_result = analyzer.analyze(generated)
    print("Сгенерированный пароль:", generated)
    print(
        "Вердикт:",
        VERDICT_LABELS[generated_result.verdict],
        f"(энтропия {generated_result.entropy_bits:.2f} бит)",
    )

    section("8. checksum — контроль целостности по SHA-256")
    checker = IntegrityChecker(DICT_PATH)
    print("SHA-256 словаря:", checker.calculate())
    print("Сумма сохранена:", checker.checksum_path.exists())
    if checker.checksum_path.exists():
        print("Целостность подтверждена:", checker.verify())

    section("9. report_builder — консольный и JSON-отчёт")
    result = analyzer.analyze(STRONG_PASSWORD)
    builder = ReportBuilder()
    print(builder.build_console(result))
    print("\nJSON:")
    print(builder.build_json(result))


if __name__ == "__main__":
    main()
