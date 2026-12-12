"""Обработка строк для учётных записей и журнала событий.

Модуль не зависит от остальных модулей пакета. Здесь собраны
нормализация имён пользователей, проверка допустимых символов,
разбор строк журнала, разбор порта, сборка отчёта и обращение к
внешнему сервису аутентификации.
"""

import re
import unicodedata
from typing import Any

USERNAME_MIN_LENGTH = 3
USERNAME_MAX_LENGTH = 32
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_-]+")
PORT_MIN = 0
PORT_MAX = 65535


def normalize_username(raw: str | None) -> str:
    """Приводит имя пользователя к канонической форме.

    Выполняется NFKC-нормализация Unicode, удаление пробелов по краям
    и приведение к нижнему регистру через casefold(). casefold()
    корректнее lower() для идентификаторов: например, «Straße»
    превращается в «strasse».

    :param raw: Исходная строка.
    :return: Нормализованная строка.
    :raises ValueError: Если raw равно None.
    :raises TypeError: Если raw не является строкой.
    """
    if raw is None:
        raise ValueError("username must not be None")
    if not isinstance(raw, str):
        raise TypeError("username must be a string")
    return unicodedata.normalize("NFKC", raw).strip().casefold()


def is_valid_username(username: str | None) -> bool:
    """Проверяет имя пользователя по allowlist символов.

    Разрешены только латинские буквы, цифры, подчёркивание и дефис;
    длина — от 3 до 32 символов. Пустая строка, None, кириллица и
    эмодзи отклоняются.

    :param username: Проверяемое имя.
    :return: True, если имя допустимо.
    """
    if not isinstance(username, str):
        return False
    length_ok = (
        USERNAME_MIN_LENGTH <= len(username) <= USERNAME_MAX_LENGTH
    )
    if not length_ok:
        return False
    return USERNAME_PATTERN.fullmatch(username) is not None


def parse_log_line(line: str) -> dict[str, str]:
    """Разбирает строку журнала на четыре поля.

    Используется split(" ", 3), поэтому пробелы внутри сообщения
    сохраняются.

    :param line: Строка вида «2025-01-01 INFO alice login_ok».
    :return: Словарь с ключами timestamp, level, user, message.
    :raises TypeError: Если line не является строкой.
    :raises ValueError: Если полей меньше четырёх или поле пустое.
    """
    if not isinstance(line, str):
        raise TypeError("log line must be a string")
    parts = line.split(" ", 3)
    if len(parts) < 4 or not all(parts):
        raise ValueError("log line must contain at least 4 fields")
    timestamp, level, user, message = parts
    return {
        "timestamp": timestamp,
        "level": level,
        "user": user,
        "message": message,
    }


def parse_port(value: str) -> int:
    """Преобразует строку в номер порта.

    :param value: Строка с целым числом.
    :return: Номер порта в диапазоне 0–65535.
    :raises ValueError: Если значение не строка, не число или порт
        вне допустимого диапазона.
    """
    if not isinstance(value, str):
        raise ValueError("port must be a string with an integer")
    try:
        port = int(value)
    except ValueError as exc:
        raise ValueError("port must be an integer") from exc
    if not PORT_MIN <= port <= PORT_MAX:
        raise ValueError(
            f"port must be between {PORT_MIN} and {PORT_MAX}"
        )
    return port


def build_report(events: list[dict[str, Any]]) -> str:
    """Собирает текстовый отчёт из событий аудита.

    Строки соединяются через "".join(), а не через конкатенацию в
    цикле: это линейная сложность вместо квадратичной.

    :param events: Список словарей с полями timestamp, level, user,
        message.
    :return: Текст отчёта; каждая строка заканчивается переводом
        строки. Для пустого списка возвращается пустая строка.
    :raises TypeError: Если events не список или элемент не словарь.
    :raises ValueError: Если в событии отсутствует нужное поле.
    """
    if not isinstance(events, list):
        raise TypeError("events must be a list")
    chunks = []
    for event in events:
        if not isinstance(event, dict):
            raise TypeError("each event must be a dict")
        try:
            line = (
                f"{event['timestamp']} {event['level']} "
                f"{event['user']} {event['message']}"
            )
        except KeyError as exc:
            raise ValueError(f"event is missing field {exc}") from exc
        chunks.append(line + "\n")
    return "".join(chunks)


def check_login(user: str, auth_service: Any) -> bool:
    """Проверяет вход через внешний сервис аутентификации.

    Функция не выполняет сетевых вызовов самостоятельно: сервис
    передаётся снаружи, что позволяет подменить его Mock в тестах.

    :param user: Имя пользователя.
    :param auth_service: Объект с методом authenticate(user).
    :return: True, если сервис подтвердил вход.
    """
    if not isinstance(user, str) or not user:
        return False
    return bool(auth_service.authenticate(user))
