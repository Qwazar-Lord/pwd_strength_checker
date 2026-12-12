"""Проверка входных данных, общая для всех модулей проекта.

Модуль не импортирует другие модули проекта, поэтому не создаёт
циклических зависимостей. Проверки выполняются на границе модулей:
именно здесь отсекаются неверные типы, пустые значения и слишком
длинные строки, которые могут прийти извне.
"""

from pathlib import Path

MAX_PASSWORD_LENGTH = 1024
MIN_ALLOWED_LENGTH = 4
MAX_ALLOWED_LENGTH = 128


def validate_password(password: str) -> str:
    """Проверяет пароль, поступивший извне.

    :param password: Проверяемый пароль.
    :return: Тот же пароль, если проверка пройдена.
    :raises TypeError: Если пароль не является строкой.
    :raises ValueError: Если пароль пустой или слишком длинный.
    """
    if not isinstance(password, str):
        raise TypeError("Пароль должен быть строкой")
    if not password:
        raise ValueError("Пароль не может быть пустым")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValueError(
            "Длина пароля не должна превышать "
            f"{MAX_PASSWORD_LENGTH} символов"
        )
    return password


def validate_min_length(min_length: int) -> int:
    """Проверяет минимальную длину пароля из настроек.

    :param min_length: Минимальная длина пароля.
    :return: Проверенное значение.
    :raises TypeError: Если значение не целое число.
    :raises ValueError: Если значение вне диапазона 4–128.
    """
    # bool является подклассом int, поэтому исключаем его явно
    if isinstance(min_length, bool) or not isinstance(
        min_length, int
    ):
        raise TypeError("Минимальная длина должна быть целым числом")
    if not MIN_ALLOWED_LENGTH <= min_length <= MAX_ALLOWED_LENGTH:
        raise ValueError(
            f"Минимальная длина должна быть от {MIN_ALLOWED_LENGTH} "
            f"до {MAX_ALLOWED_LENGTH}"
        )
    return min_length


def validate_path(path: str | Path) -> Path:
    """Проверяет путь к файлу.

    :param path: Путь в виде строки или pathlib.Path.
    :return: Путь в виде Path.
    :raises TypeError: Если путь не строка и не Path.
    :raises ValueError: Если путь пустой.
    """
    if isinstance(path, str):
        if not path.strip():
            raise ValueError("Путь не может быть пустым")
        return Path(path)
    if isinstance(path, Path):
        return path
    raise TypeError("Путь должен быть строкой или pathlib.Path")
