"""Генерация надёжных паролей с помощью модуля secrets.

Используется криптографически стойкий генератор secrets и наборы
символов из string. Модуль random сознательно не применяется:
его последовательность предсказуема и не подходит для паролей.
"""

import secrets
import string

MIN_LENGTH = 8
MAX_LENGTH = 128
DEFAULT_LENGTH = 16

LOWERCASE = string.ascii_lowercase
UPPERCASE = string.ascii_uppercase
DIGITS = string.digits
SPECIAL = "!@#$%^&*()-_=+"


class PasswordGenerator:
    """Генерирует пароли, содержащие все группы символов."""

    def __init__(self, length: int = DEFAULT_LENGTH) -> None:
        """Создаёт генератор заданной длины.

        :param length: Длина пароля (8–128).
        :raises TypeError: Если длина не целое число.
        :raises ValueError: Если длина вне диапазона 8–128.
        """
        # bool является подклассом int, поэтому исключаем его явно
        if isinstance(length, bool) or not isinstance(length, int):
            raise TypeError("Длина пароля должна быть целым числом")
        if not MIN_LENGTH <= length <= MAX_LENGTH:
            raise ValueError(
                f"Длина пароля должна быть от {MIN_LENGTH} "
                f"до {MAX_LENGTH}"
            )
        self._length = length

    @property
    def length(self) -> int:
        """Возвращает длину генерируемых паролей."""
        return self._length

    def generate(self) -> str:
        """Генерирует пароль и перемешивает его символы.

        В пароле гарантированно есть строчная и прописная буквы,
        цифра и спецсимвол. Каждый символ выбирается через secrets.

        :return: Пароль заданной длины.
        """
        chars = [
            secrets.choice(LOWERCASE),
            secrets.choice(UPPERCASE),
            secrets.choice(DIGITS),
            secrets.choice(SPECIAL),
        ]
        alphabet = LOWERCASE + UPPERCASE + DIGITS + SPECIAL
        while len(chars) < self._length:
            chars.append(secrets.choice(alphabet))
        self._shuffle(chars)
        return "".join(chars)

    @staticmethod
    def _shuffle(chars: list[str]) -> None:
        """Перемешивает символы алгоритмом Фишера — Йетса.

        Используется secrets.randbelow, а не random.shuffle, чтобы
        перемешивание оставалось криптографически стойким.

        :param chars: Список символов пароля.
        """
        for index in range(len(chars) - 1, 0, -1):
            swap_with = secrets.randbelow(index + 1)
            chars[index], chars[swap_with] = (
                chars[swap_with],
                chars[index],
            )
