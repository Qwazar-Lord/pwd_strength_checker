"""Формирование отчёта в консольном и JSON-формате."""

import json

from pwdchecker.models import VERDICT_LABELS, AnalysisResult


class ReportBuilder:
    """Формирование отчёта в консольном и JSON-формате."""

    def build_console(self, result: AnalysisResult) -> str:
        """Возвращает текстовый отчёт для вывода в консоль.

        :param result: Результат анализа пароля.
        :return: Многострочный текстовый отчёт.
        :raises TypeError: Если передан не AnalysisResult.
        """
        if not isinstance(result, AnalysisResult):
            raise TypeError("Ожидается объект AnalysisResult")

        verdict_text = VERDICT_LABELS[result.verdict]

        lines = [
            "Результат проверки пароля",
            "-" * 30,
            f"Длина пароля: {result.password_length}",
            f"Энтропия: {result.entropy_bits:.1f} бит",
            "В словаре слабых паролей: "
            f"{'Да' if result.in_dictionary else 'Нет'}",
            "Leet-вариант словарного слова: "
            f"{'Да' if result.is_leet_variant else 'Нет'}",
            "",
            "Оценка сложности:",
            f"  Длина: {result.complexity.length}",
            f"  Категорий символов: "
            f"{result.complexity.categories_used}/4",
            f"  Достаточная длина (>=12): "
            f"{'Да' if result.complexity.is_long_enough else 'Нет'}",
            "",
            f"Итоговый вердикт: {verdict_text}",
        ]
        if result.verdict == "weak":
            lines.append(
                "Рекомендация: используйте более длинный пароль, "
                "которого нет в словарях."
            )
        elif result.verdict == "medium":
            lines.append(
                "Рекомендация: добавьте больше символов "
                "и разнообразия для надёжности."
            )
        return "\n".join(lines)

    def build_json(self, result: AnalysisResult) -> str:
        """Возвращает отчёт в формате JSON.

        :param result: Результат анализа пароля.
        :return: Строка JSON с результатами проверки.
        :raises TypeError: Если передан не AnalysisResult.
        """
        if not isinstance(result, AnalysisResult):
            raise TypeError("Ожидается объект AnalysisResult")

        data = {
            "password_length": result.password_length,
            "entropy_bits": round(result.entropy_bits, 2),
            "in_dictionary": result.in_dictionary,
            "is_leet_variant": result.is_leet_variant,
            "complexity": {
                "length": result.complexity.length,
                "categories_used": result.complexity.categories_used,
                "is_long_enough": result.complexity.is_long_enough,
            },
            "verdict": result.verdict,
        }
        return json.dumps(data, ensure_ascii=False, indent=2)
