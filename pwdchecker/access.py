"""Разграничение доступа и буфер событий аудита.

Модуль работает только со списками и стандартной библиотекой,
поэтому не создаёт циклических зависимостей. Списки ролей и
allowlist не изменяются: функции возвращают новые объекты.
"""

import json
from pathlib import Path
from typing import Any


def has_access(
    user_roles: list[str], allowed_roles: list[str]
) -> bool:
    """Проверяет пересечение ролей пользователя и разрешённых ролей.

    :param user_roles: Роли пользователя.
    :param allowed_roles: Роли, дающие доступ.
    :return: True, если хотя бы одна роль входит в allowed_roles.
    :raises TypeError: Если аргумент не является списком.
    """
    if not isinstance(user_roles, list) or not isinstance(
        allowed_roles, list
    ):
        raise TypeError("roles must be lists")
    return any(role in allowed_roles for role in user_roles)


def filter_allowed(
    items: list[Any], allowlist: list[Any]
) -> list[Any]:
    """Оставляет элементы, входящие в allowlist.

    Возвращается новый список; исходный items не изменяется.

    :param items: Проверяемые элементы.
    :param allowlist: Разрешённые значения.
    :return: Новый список элементов из allowlist.
    :raises TypeError: Если аргумент не является списком.
    """
    if not isinstance(items, list) or not isinstance(allowlist, list):
        raise TypeError("items and allowlist must be lists")
    return [item for item in items if item in allowlist]


def load_access_config(path: str | Path) -> list[str]:
    """Загружает список разрешённых ролей из JSON-файла.

    :param path: Путь к JSON-файлу с ключом allowed_roles.
    :return: Новый список разрешённых ролей.
    :raises TypeError: Если путь не строка и не Path.
    :raises ValueError: Если файл не читается, содержит неверный JSON
        или поле allowed_roles имеет неверный тип.
    """
    if isinstance(path, str):
        path = Path(path)
    if not isinstance(path, Path):
        raise TypeError("path must be str or pathlib.Path")
    try:
        with path.open(encoding="utf-8") as stream:
            data = json.load(stream)
    except (OSError, ValueError) as exc:
        raise ValueError(
            f"cannot read access config: {path}"
        ) from exc
    if isinstance(data, dict):
        roles = data.get("allowed_roles")
    else:
        roles = None
    if not isinstance(roles, list) or not all(
        isinstance(role, str) for role in roles
    ):
        raise ValueError("allowed_roles must be a list of strings")
    return list(roles)


class AuditBuffer:
    """Буфер событий аудита с изолированным списком на экземпляр."""

    def __init__(self) -> None:
        """Создаёт пустой буфер."""
        self._events: list[dict[str, Any]] = []

    def add_event(self, event: dict[str, Any]) -> None:
        """Добавляет событие в буфер.

        Событие копируется, чтобы внешний словарь не стал псевдонимом
        внутреннего состояния буфера.

        :param event: Словарь события.
        :raises TypeError: Если event не является словарём.
        """
        if not isinstance(event, dict):
            raise TypeError("event must be a dict")
        self._events.append(dict(event))

    def get_last(self, n: int) -> list[dict[str, Any]]:
        """Возвращает последние n событий.

        :param n: Количество событий; при n <= 0 возвращается [].
        :return: Новый список (срез) событий.
        :raises TypeError: Если n не целое число.
        """
        if isinstance(n, bool) or not isinstance(n, int):
            raise TypeError("n must be an integer")
        if n <= 0:
            return []
        return self._events[-n:]

    def flush(self) -> list[dict[str, Any]]:
        """Возвращает все события и очищает буфер.

        :return: Новый список событий.
        """
        events = list(self._events)
        self._events.clear()
        return events

    def count_events(self, level: str) -> int:
        """Считает события с указанным уровнем.

        :param level: Уровень события (INFO, WARNING и т. п.).
        :return: Количество событий.
        """
        return sum(
            1 for event in self._events if event.get("level") == level
        )

    def __len__(self) -> int:
        """Возвращает число событий в буфере."""
        return len(self._events)
