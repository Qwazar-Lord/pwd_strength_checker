"""Расчёт энтропии пароля.

Энтропия оценивается по формуле E = L * log2(N), где L — длина пароля,
а N — размер алфавита, определённый по группам использованных символов.
"""

import math
import string

from src.validators import validate_password


class EntropyCalculator:  # pylint: disable=too-few-public-methods
    """Расчёт энтропии пароля по формуле E = L * log2(N).

    У класса один публичный метод, поэтому предупреждение
    too-few-public-methods отключено осознанно.
    """

    def calculate(self, password: str) -> float:
        """Возвращает энтропию пароля в битах.

        :param password: Проверяемый пароль.
        :return: Энтропия в битах.
        :raises TypeError: Если пароль не строка.
        :raises ValueError: Если пароль пустой или слишком длинный.
        """
        validate_password(password)
        n = self._alphabet_size(password)
        if n == 0:
            return 0.0
        return len(password) * math.log2(n)

    def _alphabet_size(self, password: str) -> int:
        """Определяет размер алфавита по группам использованных символов."""
        size = 0
        if any(c in string.ascii_lowercase for c in password):
            size += 26
        if any(c in string.ascii_uppercase for c in password):
            size += 26
        if any(c in string.digits for c in password):
            size += 10
        if any(c in string.punctuation for c in password):
            size += len(string.punctuation)
        return size
