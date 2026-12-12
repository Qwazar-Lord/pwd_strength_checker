"""Консольный интерфейс утилиты проверки паролей."""

from getpass import getpass
from pathlib import Path

from pwdchecker.checksum import IntegrityChecker, IntegrityError
from pwdchecker.dictionary_loader import DictionaryError, DictionaryLoader
from pwdchecker.models import VERDICT_LABELS, AnalysisResult
from pwdchecker.password_analyzer import PasswordAnalyzer
from pwdchecker.password_generator import DEFAULT_LENGTH, PasswordGenerator
from pwdchecker.report_builder import ReportBuilder


class UserInterface:  # pylint: disable=too-few-public-methods
    """Консольный интерфейс программы с полным меню.

    Наружу открыт только метод run(), остальные экраны —
    внутренние обработчики, поэтому too-few-public-methods
    отключено осознанно.
    """

    def __init__(
        self,
        analyzer: PasswordAnalyzer,
        reporter: ReportBuilder,
        dictionary_path: Path = Path(
            "data/dictionaries/sample_weak_passwords.txt"
        ),
    ) -> None:
        """Создаёт интерфейс.

        :param analyzer: Анализатор паролей.
        :param reporter: Построитель отчётов.
        :param dictionary_path: Путь к файлу словаря по умолчанию.
        """
        self._analyzer = analyzer
        self._reporter = reporter
        self._dictionary_path = dictionary_path
        self._checked_count = 0
        self._last_result: AnalysisResult | None = None

    def run(self) -> None:
        """Запускает цикл главного меню."""
        while True:
            self._print_main_menu()
            choice = input("Выберите пункт (0-8): ").strip()
            if choice == "0":
                print("До свидания!")
                break
            if choice == "1":
                self._check_password_flow()
            elif choice == "2":
                self._check_password_from_file_flow()
            elif choice == "3":
                self._settings_flow()
            elif choice == "4":
                self._export_json_flow()
            elif choice == "5":
                self._help_flow()
            elif choice == "6":
                self._export_dictionary_flow()
            elif choice == "7":
                self._generate_password_flow()
            elif choice == "8":
                self._integrity_flow()
            else:
                print("[ОШИБКА] Введите число от 0 до 8.")
                input("Нажмите Enter для продолжения...")

    def _print_main_menu(self) -> None:
        """Печатает главное меню."""
        title = "ГЛАВНОЕ МЕНЮ"
        counter = f"Паролей проверено: {self._checked_count}"
        gap = 58 - len(title) - len(counter) - 2
        print("+" + "-" * 58 + "+")
        print("| " + title + " " * gap + counter + " |")
        print("+" + "-" * 58 + "+")
        print("|                                                        |")
        print("|  1. Проверить новый пароль                             |")
        print("|  2. Проверить пароль из файла                          |")
        print("|  3. Настройки                                          |")
        print("|  4. Экспорт отчёта в JSON                              |")
        print("|  5. Справка                                            |")
        print("|  6. Выгрузить словарь в файл                           |")
        print("|  7. Сгенерировать надёжный пароль                      |")
        print("|  8. Проверить целостность словаря                      |")
        print("|  0. Выход                                              |")
        print("|                                                        |")
        print("+" + "-" * 58 + "+")

    def _check_password_flow(self) -> None:
        """Экран ввода пароля и проверка."""
        print("+" + "-" * 58 + "+")
        print("| " + "ВВОД ПАРОЛЯ".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print("|                                                        |")
        print("|  Введите пароль для проверки: ", end="")
        password = getpass("")
        print("                                                  |")
        print("|  (вводимые символы не отображаются)                     |")
        print("|                                                        |")
        print("+" + "-" * 58 + "+")

        if not password:
            print("[ОШИБКА] Пароль не может быть пустым.")
            input("Нажмите Enter для возврата в меню...")
            return

        try:
            result = self._analyzer.analyze(password)
        except (TypeError, ValueError) as exc:
            print(f"[ОШИБКА] {exc}")
            input("Нажмите Enter для возврата в меню...")
            return

        self._checked_count += 1
        self._last_result = result
        self._print_result_screen(result)

    def _check_password_from_file_flow(self) -> None:
        """Пакетная проверка паролей из файла."""
        filepath = input(
            "Введите путь к файлу с паролями (по одному на строку): "
        ).strip()
        if not filepath:
            print("[ОШИБКА] Путь не указан.")
            input("Нажмите Enter для возврата в меню...")
            return

        path = Path(filepath)
        if not path.exists():
            print(f"[ОШИБКА] Файл не найден: {filepath}")
            input("Нажмите Enter для возврата в меню...")
            return

        try:
            with path.open("r", encoding="utf-8") as f:
                passwords = [line.strip() for line in f if line.strip()]
        except OSError:
            print("[ОШИБКА] Не удалось прочитать файл.")
            input("Нажмите Enter для возврата в меню...")
            return

        if not passwords:
            print("[ОШИБКА] Файл пуст.")
            input("Нажмите Enter для возврата в меню...")
            return

        print(f"\nНайдено паролей: {len(passwords)}. Начинаю проверку...\n")
        processed = 0
        for pwd in passwords:
            try:
                result = self._analyzer.analyze(pwd)
            except (TypeError, ValueError):
                print(f"  {pwd[:20]:20} -> [ОШИБКА] Недопустимый пароль")
                continue
            self._checked_count += 1
            self._last_result = result
            processed += 1
            print(
                f"  {pwd[:20]:20} -> {result.verdict.upper()} "
                f"(энтропия: {result.entropy_bits:.1f} бит)"
            )

        print(f"\nПроверка завершена. Обработано паролей: {processed}")
        input("Нажмите Enter для возврата в меню...")

    def _print_result_screen(self, result: AnalysisResult) -> None:
        """Экран результата проверки пароля."""
        verdict_text = VERDICT_LABELS[result.verdict]

        print("+" + "-" * 58 + "+")
        print("| " + "РЕЗУЛЬТАТ ПРОВЕРКИ ПАРОЛЯ".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print("|                                                        |")
        mask = "*" * min(result.password_length, 12)
        print("|  Пароль: " + mask + " " * (46 - len(mask)) + "|")
        print("|                                                        |")
        print(f"|  Вердикт: {verdict_text}" + " " * (50 - len(verdict_text) - 10) + "|")
        print("|                                                        |")
        print(
            f"|  Длина пароля: {result.password_length}"
            + " " * (42 - len(str(result.password_length)))
            + "|"
        )
        print(
            f"|  Энтропия: {result.entropy_bits:.1f} бит"
            + " " * (43 - len(f"{result.entropy_bits:.1f}"))
            + "|"
        )
        dict_str = "Да" if result.in_dictionary else "Нет"
        print(
            f"|  В словаре слабых паролей: {dict_str}"
            + " " * (50 - len(dict_str) - 25)
            + "|"
        )
        leet_str = "Да" if result.is_leet_variant else "Нет"
        print(
            f"|  Leet-вариант словарного слова: {leet_str}"
            + " " * (50 - len(leet_str) - 29)
            + "|"
        )
        print("|                                                        |")
        print("|  Оценка сложности:                                     |")
        print(
            f"|    Категорий символов использовано: "
            f"{result.complexity.categories_used}/4"
            + " " * (26 - len(str(result.complexity.categories_used)))
            + "|"
        )
        long_str = "Да" if result.complexity.is_long_enough else "Нет"
        print(
            f"|    Достаточная длина (>=12): {long_str}"
            + " " * (50 - len(long_str) - 23)
            + "|"
        )
        print("|                                                        |")
        if result.verdict == "weak":
            rec = "используйте более длинный пароль, которого нет в словарях."
        elif result.verdict == "medium":
            rec = "добавьте больше символов и разнообразия для надёжности."
        else:
            rec = "пароль надёжный, можно использовать."
        print(f"|  Рекомендация: {rec}" + " " * (50 - len(rec) - 14) + "|")
        print("|                                                        |")
        print("|  Нажмите Enter для возврата в меню                     |")
        print("+" + "-" * 58 + "+")
        input()

    def _export_json_flow(self) -> None:
        """Экспорт отчёта в JSON."""
        if self._last_result is None:
            print("[ОШИБКА] Ещё не было проверок. Сначала проверьте пароль.")
            input("Нажмите Enter для возврата в меню...")
            return

        print("+" + "-" * 58 + "+")
        print("| " + "ЭКСПОРТ В JSON".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print("|                                                        |")
        print("|  Введите имя файла для сохранения: ", end="")
        filename = input().strip()
        if not filename:
            filename = "report.json"

        try:
            data = self._reporter.build_json(self._last_result)
            with open(filename, "w", encoding="utf-8") as f:
                f.write(data)
            saved_msg = f"[OK] Отчёт сохранён в файл {filename}"
            print("|  " + saved_msg + " " * (56 - len(saved_msg)) + "|")
        except (OSError, TypeError, ValueError):
            err_msg = "[ОШИБКА] Не удалось сохранить файл."
            print("|  " + err_msg + " " * (56 - len(err_msg)) + "|")

        print("|                                                        |")
        print("|  Нажмите Enter для возврата в меню                     |")
        print("+" + "-" * 58 + "+")
        input()

    def _export_dictionary_flow(self) -> None:
        """Выгружает словарь в файл, указанный пользователем."""

        def line(text: str = "") -> str:
            s = "|  " + text
            pad = 59 - len(s)
            if pad < 0:
                s = s[:59]
                pad = 0
            return s + " " * pad + "|"

        loader = DictionaryLoader(self._dictionary_path)
        words = loader.load()

        print("+" + "-" * 58 + "+")
        print("| " + "ВЫГРУЗКА СЛОВАРЯ В ФАЙЛ".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print(line())
        print(line(f"Текущий словарь: {self._dictionary_path}"))
        print(line(f"Слов в словаре: {len(words)}"))
        print(line())
        print(line("Куда выгрузить словарь? Укажите путь к файлу,"))
        print(line("например: D:\\temp\\my_dictionary.txt"))
        print("+" + "-" * 58 + "+")
        dest_input = input("Путь для выгрузки: ").strip()

        if not dest_input:
            print("[ОШИБКА] Путь не указан.")
            input("Нажмите Enter для возврата в меню...")
            return

        dest = Path(dest_input)
        try:
            count = loader.export(dest)
            message = f"[OK] Словарь выгружен: {count} слов"
            print(f"{message} -> {dest.resolve()}")
        except (DictionaryError, TypeError, ValueError) as exc:
            print(f"[ОШИБКА] {exc}")

        input("Нажмите Enter для возврата в меню...")

    def _settings_flow(self) -> None:
        """Экран настроек."""
        while True:
            print("+" + "-" * 58 + "+")
            print("| " + "НАСТРОЙКИ".center(56) + " |")
            print("+" + "-" * 58 + "+")
            print("|                                                        |")
            path_str = str(self._dictionary_path)
            print(
                f"|  1. Путь к файлу словаря: {path_str}"
                + " " * (44 - len(path_str))
                + "|"
            )
            print("|  2. Язык отчёта: русский                               |")
            print("|  3. Минимальная длина пароля: 12                       |")
            print("|                                                        |")
            print("|  0. Назад в главное меню                               |")
            print("|                                                        |")
            print("+" + "-" * 58 + "+")
            choice = input("Выберите пункт (0-3): ").strip()
            if choice == "0":
                break
            if choice == "1":
                new_path = input("Новый путь к словарю: ").strip()
                if new_path:
                    try:
                        new_path_obj = Path(new_path)
                        self._analyzer.set_dictionary_path(new_path_obj)
                        self._dictionary_path = new_path_obj
                        print("[OK] Путь к словарю обновлён.")
                    except (TypeError, ValueError) as exc:
                        print(f"[ОШИБКА] {exc}")
                    input("Нажмите Enter...")
            elif choice == "2":
                print("[ИНФО] Язык отчёта: русский (по умолчанию).")
                input("Нажмите Enter...")
            elif choice == "3":
                raw = input("Новая минимальная длина: ").strip()
                try:
                    new_len = int(raw)
                except ValueError:
                    print("[ОШИБКА] Введите целое число.")
                    input("Нажмите Enter...")
                    continue
                try:
                    self._analyzer.set_min_length(new_len)
                    print(f"[OK] Минимальная длина установлена: {new_len}")
                except (TypeError, ValueError) as exc:
                    print(f"[ОШИБКА] {exc}")
                input("Нажмите Enter...")
            else:
                print("[ОШИБКА] Введите число от 0 до 3.")
                input("Нажмите Enter...")

    def _generate_password_flow(self) -> None:
        """Генерирует пароль и сразу проверяет его надёжность."""
        print("+" + "-" * 58 + "+")
        print("| " + "ГЕНЕРАЦИЯ ПАРОЛЯ".center(56) + " |")
        print("+" + "-" * 58 + "+")
        raw = input("Длина пароля (8-128, Enter = 16): ").strip()
        if not raw:
            length = DEFAULT_LENGTH
        else:
            try:
                length = int(raw)
            except ValueError:
                print("[ОШИБКА] Введите целое число.")
                input("Нажмите Enter для возврата в меню...")
                return
        try:
            password = PasswordGenerator(length).generate()
        except (TypeError, ValueError) as exc:
            print(f"[ОШИБКА] {exc}")
            input("Нажмите Enter для возврата в меню...")
            return

        print(f"[OK] Сгенерирован пароль: {password}")
        self._checked_count += 1
        self._last_result = self._analyzer.analyze(password)
        self._print_result_screen(self._last_result)

    def _integrity_flow(self) -> None:
        """Проверяет целостность словаря по контрольной сумме."""
        checker = IntegrityChecker(self._dictionary_path)
        print("+" + "-" * 58 + "+")
        print("| " + "ЦЕЛОСТНОСТЬ СЛОВАРЯ".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print(f"Файл: {self._dictionary_path}")
        print(f"Контрольная сумма: {checker.checksum_path.name}")

        if not checker.checksum_path.exists():
            try:
                created = checker.save()
            except IntegrityError as exc:
                print(f"[ОШИБКА] {exc}")
            else:
                print(
                    f"[OK] Контрольная сумма создана: {created.name}"
                )
        else:
            try:
                is_valid = checker.verify()
            except IntegrityError as exc:
                print(f"[ОШИБКА] {exc}")
            else:
                if is_valid:
                    print("[OK] Целостность словаря подтверждена.")
                else:
                    print(
                        "[ОШИБКА] Словарь изменён после "
                        "создания суммы."
                    )

        input("Нажмите Enter для возврата в меню...")

    def _help_flow(self) -> None:
        """Экран справки."""
        print("+" + "-" * 58 + "+")
        print("| " + "СПРАВКА".center(56) + " |")
        print("+" + "-" * 58 + "+")
        print("|                                                        |")
        print("|  Утилита оценивает стойкость пароля по критериям:      |")
        print("|    - длина пароля                                      |")
        print("|    - использование групп символов (строчные,           |")
        print("|      прописные, цифры, спецсимволы)                    |")
        print("|    - энтропия по формуле E = L * log2(N)               |")
        print("|    - наличие в словарных базах                         |")
        print("|    - leet-варианты (p@ssw0rd и т.п.)                   |")
        print("|                                                        |")
        print("|  Вердикты:                                             |")
        print("|    СЛАБЫЙ   - пароль в словаре или слишком простой     |")
        print("|    СРЕДНИЙ  - приемлемый, но можно лучше               |")
        print("|    НАДЁЖНЫЙ - сложный пароль, подходит для использования|")
        print("|                                                        |")
        for text in (
            "Дополнительно:",
            "  7 - генерация надёжного пароля",
            "  8 - контроль целостности словаря",
            "",
        ):
            print("|  " + text.ljust(55) + "|")
        print("|  Нажмите Enter для возврата в меню                     |")
        print("+" + "-" * 58 + "+")
        input()
