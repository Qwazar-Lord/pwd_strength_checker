"""Проверка пароля по словарю, включая leet-варианты."""

from pwdchecker.validators import validate_password


class DictionaryChecker:
    """Проверка пароля на совпадение со словарём и leet-вариантами."""

    def __init__(self, dictionary: set[str]) -> None:
        """Создаёт проверяющий.

        :param dictionary: Множество словарных слов в нижнем регистре.
        :raises TypeError: Если передан не set.
        """
        if not isinstance(dictionary, set):
            raise TypeError("Словарь должен быть множеством строк")
        self._dictionary = dictionary
        self._leet_map = {
            "@": "a", "0": "o", "1": "i", "3": "e", "$": "s"
        }

    def check_exact(self, password: str) -> bool:
        """Проверяет точное совпадение пароля со словарным словом.

        :param password: Проверяемый пароль.
        :return: True, если пароль есть в словаре.
        :raises TypeError: Если пароль не строка.
        :raises ValueError: Если пароль пустой или слишком длинный.
        """
        validate_password(password)
        return password.lower() in self._dictionary

    def check_leet(self, password: str) -> bool:
        """Проверяет совпадение пароля со словом после leet-замен.

        :param password: Проверяемый пароль.
        :return: True, если leet-вариант есть в словаре.
        :raises TypeError: Если пароль не строка.
        :raises ValueError: Если пароль пустой или слишком длинный.
        """
        validate_password(password)
        transformed = self._apply_leet_map(password)
        return transformed in self._dictionary

    def _apply_leet_map(self, password: str) -> str:
        """Заменяет leet-символы на соответствующие буквы."""
        return "".join(
            self._leet_map.get(ch, ch) for ch in password.lower()
        )
