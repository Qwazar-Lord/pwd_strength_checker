"""Тесты консольного интерфейса (с подменой ввода)."""

from pathlib import Path

import pytest

from pwdchecker.dictionary_loader import DictionaryLoader
from pwdchecker.models import AnalysisResult, ComplexityReport
from pwdchecker.password_analyzer import PasswordAnalyzer
from pwdchecker.report_builder import ReportBuilder
from pwdchecker.ui import UserInterface

DICT_PATH = Path("data/dictionaries/sample_weak_passwords.txt")


class FakeInput:
    """Подменяет input(), выдавая заранее заданную последовательность."""

    def __init__(self, values: list[str]) -> None:
        self._values = list(values)

    def __call__(self, prompt: str = "") -> str:
        value = self._values.pop(0)
        return value


def make_ui() -> UserInterface:
    loader = DictionaryLoader(DICT_PATH)
    return UserInterface(PasswordAnalyzer(loader), ReportBuilder())


def test_main_menu_output(capsys: pytest.CaptureFixture) -> None:
    ui = make_ui()
    ui._print_main_menu()
    out = capsys.readouterr().out
    assert "ГЛАВНОЕ МЕНЮ" in out
    assert "6. Выгрузить словарь в файл" in out
    assert "7. Сгенерировать надёжный пароль" in out
    assert "8. Проверить целостность словаря" in out


def test_check_password_flow_sets_result(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "password")
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._check_password_flow()

    out = capsys.readouterr().out
    assert "РЕЗУЛЬТАТ ПРОВЕРКИ ПАРОЛЯ" in out
    assert ui._checked_count == 1
    assert ui._last_result is not None


def test_check_password_empty(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "")
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._check_password_flow()

    out = capsys.readouterr().out
    assert "Пароль не может быть пустым" in out
    assert ui._checked_count == 0


def test_check_file_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    source = tmp_path / "passwords.txt"
    source.write_text("password\nqwerty\n", encoding="utf-8")
    monkeypatch.setattr("builtins.input", FakeInput([str(source), ""]))

    ui._check_password_from_file_flow()

    out = capsys.readouterr().out
    assert "Проверка завершена" in out
    assert ui._checked_count == 2
    assert ui._last_result is not None


def test_check_file_flow_empty_path(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["", ""]))

    ui._check_password_from_file_flow()

    assert "Путь не указан" in capsys.readouterr().out


def test_check_file_flow_missing_file(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["no_such_file.txt", ""]))

    ui._check_password_from_file_flow()

    assert "Файл не найден" in capsys.readouterr().out


def test_check_file_flow_directory(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    directory = tmp_path / "dir"
    directory.mkdir()
    monkeypatch.setattr("builtins.input", FakeInput([str(directory), ""]))

    ui._check_password_from_file_flow()

    assert "Не удалось прочитать файл" in capsys.readouterr().out


def test_check_file_flow_empty_file(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    source = tmp_path / "empty.txt"
    source.write_text("\n\n", encoding="utf-8")
    monkeypatch.setattr("builtins.input", FakeInput([str(source), ""]))

    ui._check_password_from_file_flow()

    assert "Файл пуст" in capsys.readouterr().out


def test_check_file_flow_too_long_password(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    source = tmp_path / "long.txt"
    source.write_text("a" * 1025 + "\n", encoding="utf-8")
    monkeypatch.setattr("builtins.input", FakeInput([str(source), ""]))

    ui._check_password_from_file_flow()

    assert "Недопустимый пароль" in capsys.readouterr().out


def test_export_json_without_result(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._export_json_flow()

    assert "Ещё не было проверок" in capsys.readouterr().out


def test_export_json_after_check(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    dest = tmp_path / "report.json"
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "password")
    monkeypatch.setattr("builtins.input", FakeInput(["", str(dest), ""]))

    ui._check_password_flow()
    ui._export_json_flow()

    assert dest.exists()
    assert '"verdict": "weak"' in dest.read_text(encoding="utf-8")


def test_export_json_write_error(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    directory = tmp_path / "dir"
    directory.mkdir()
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "password")
    monkeypatch.setattr("builtins.input", FakeInput(["", str(directory), ""]))

    ui._check_password_flow()
    ui._export_json_flow()

    assert "Не удалось сохранить файл" in capsys.readouterr().out


def test_export_dictionary(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    dest = tmp_path / "sub" / "dict.txt"
    monkeypatch.setattr("builtins.input", FakeInput([str(dest), ""]))

    ui._export_dictionary_flow()

    assert dest.exists()
    assert "qwerty" in dest.read_text(encoding="utf-8")
    assert "Словарь выгружен" in capsys.readouterr().out


def test_export_dictionary_empty_path(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["", ""]))

    ui._export_dictionary_flow()

    assert "Путь не указан" in capsys.readouterr().out


def test_export_dictionary_error(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    directory = tmp_path / "dir"
    directory.mkdir()
    monkeypatch.setattr("builtins.input", FakeInput([str(directory), ""]))

    ui._export_dictionary_flow()

    assert "Не удалось сохранить файл" in capsys.readouterr().out


def test_settings_exit(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["0"]))

    ui._settings_flow()

    assert "НАСТРОЙКИ" in capsys.readouterr().out


def test_settings_change_min_length(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["3", "10", "", "0"]))

    ui._settings_flow()

    assert "Минимальная длина установлена: 10" in capsys.readouterr().out


def test_settings_invalid_min_length(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["3", "1", "", "0"]))

    ui._settings_flow()

    assert "Минимальная длина должна быть от" in capsys.readouterr().out


def test_settings_non_integer(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["3", "abc", "", "0"]))

    ui._settings_flow()

    assert "Введите целое число" in capsys.readouterr().out


def test_settings_change_dictionary(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr(
        "builtins.input",
        FakeInput(["1", str(DICT_PATH), "", "0"]),
    )

    ui._settings_flow()

    assert "Путь к словарю обновлён" in capsys.readouterr().out


def test_settings_language(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["2", "", "0"]))

    ui._settings_flow()

    assert "Язык отчёта: русский" in capsys.readouterr().out


def test_settings_invalid_choice(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["9", "", "0"]))

    ui._settings_flow()

    assert "Введите число от 0 до 3" in capsys.readouterr().out


def test_help(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._help_flow()

    assert "СПРАВКА" in capsys.readouterr().out


def test_run_exit(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["0"]))

    ui.run()

    assert "До свидания" in capsys.readouterr().out


def test_run_invalid_choice(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["9", "", "0"]))

    ui.run()

    assert "Введите число от 0 до 8" in capsys.readouterr().out


def test_result_screen_all_verdicts(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["", "", ""]))

    for verdict in ("weak", "medium", "strong"):
        result = AnalysisResult(
            password_length=10,
            entropy_bits=50.0,
            in_dictionary=False,
            is_leet_variant=False,
            complexity=ComplexityReport(10, 3, False),
            verdict=verdict,
        )
        ui._print_result_screen(result)

    out = capsys.readouterr().out
    assert "СЛАБЫЙ" in out
    assert "СРЕДНИЙ" in out
    assert "НАДЁЖНЫЙ" in out


def test_check_password_flow_too_long(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "a" * 1025)
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._check_password_flow()

    assert "Длина пароля не должна превышать" in capsys.readouterr().out


def test_export_json_default_filename(
    tmp_path: Path, capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("pwdchecker.ui.getpass", lambda prompt="": "password")
    monkeypatch.setattr("builtins.input", FakeInput(["", "", ""]))

    ui._check_password_flow()
    monkeypatch.chdir(tmp_path)
    ui._export_json_flow()

    assert (tmp_path / "report.json").exists()


def test_settings_change_dictionary_error(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()

    def boom(path: Path) -> None:
        raise ValueError("Недопустимый путь")

    monkeypatch.setattr(ui._analyzer, "set_dictionary_path", boom)
    monkeypatch.setattr("builtins.input", FakeInput(["1", "bad", "", "0"]))

    ui._settings_flow()

    assert "Недопустимый путь" in capsys.readouterr().out


def test_run_dispatches_all_choices(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ui = make_ui()
    calls: list[str] = []
    methods = [
        "_check_password_flow",
        "_check_password_from_file_flow",
        "_settings_flow",
        "_export_json_flow",
        "_help_flow",
        "_export_dictionary_flow",
        "_generate_password_flow",
        "_integrity_flow",
    ]
    for name in methods:
        monkeypatch.setattr(ui, name, lambda n=name: calls.append(n))

    monkeypatch.setattr(
        "builtins.input",
        FakeInput(["1", "2", "3", "4", "5", "6", "7", "8", "0"]),
    )
    ui.run()

    assert calls == methods


def test_generate_password_flow(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["12", ""]))

    ui._generate_password_flow()

    out = capsys.readouterr().out
    assert "Сгенерирован пароль" in out
    assert "НАДЁЖНЫЙ" in out
    assert ui._checked_count == 1
    assert ui._last_result is not None


def test_generate_password_default_length(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["", ""]))

    ui._generate_password_flow()

    assert "Сгенерирован пароль" in capsys.readouterr().out
    assert ui._last_result is not None
    assert ui._last_result.password_length == 16


def test_generate_password_invalid(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["abc", ""]))

    ui._generate_password_flow()

    assert "Введите целое число" in capsys.readouterr().out
    assert ui._checked_count == 0


def test_generate_password_out_of_range(
    capsys: pytest.CaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    ui = make_ui()
    monkeypatch.setattr("builtins.input", FakeInput(["4", ""]))

    ui._generate_password_flow()

    assert "от 8 до 128" in capsys.readouterr().out


def test_integrity_creates_and_verifies(
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ui = make_ui()
    dictionary = tmp_path / "dict.txt"
    dictionary.write_text("password\n", encoding="utf-8")
    ui._dictionary_path = dictionary
    monkeypatch.setattr("builtins.input", FakeInput(["", ""]))

    ui._integrity_flow()
    ui._integrity_flow()

    out = capsys.readouterr().out
    assert "Контрольная сумма создана" in out
    assert "Целостность словаря подтверждена" in out
    assert (tmp_path / "dict.txt.sha256").exists()


def test_integrity_detects_change(
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ui = make_ui()
    dictionary = tmp_path / "dict.txt"
    dictionary.write_text("password\n", encoding="utf-8")
    ui._dictionary_path = dictionary
    monkeypatch.setattr("builtins.input", FakeInput(["", ""]))

    ui._integrity_flow()
    dictionary.write_text("changed\n", encoding="utf-8")
    ui._integrity_flow()

    assert "Словарь изменён" in capsys.readouterr().out


def test_integrity_missing_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ui = make_ui()
    ui._dictionary_path = tmp_path / "none.txt"
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._integrity_flow()

    assert "Файл не найден" in capsys.readouterr().out


def test_integrity_corrupted_checksum(
    tmp_path: Path,
    capsys: pytest.CaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ui = make_ui()
    dictionary = tmp_path / "dict.txt"
    dictionary.write_text("password\n", encoding="utf-8")
    (tmp_path / "dict.txt.sha256").write_text("  ", encoding="utf-8")
    ui._dictionary_path = dictionary
    monkeypatch.setattr("builtins.input", FakeInput([""]))

    ui._integrity_flow()

    assert "повреждён" in capsys.readouterr().out
