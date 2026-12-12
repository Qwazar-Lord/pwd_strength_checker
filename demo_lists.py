"""Демонстрация копирования списков и создания матриц (ЛР8).

Скрипт показывает разницу между псевдонимом, поверхностной копией,
срезом и deepcopy, а также ошибку создания матрицы через
[[0] * 3] * 3.
"""

import copy


def demo_matrix() -> None:
    """Показывает разницу между умножением списка и генератором."""
    print("1. Матрица через [[0] * 3] * 3:")
    wrong = [[0] * 3] * 3
    wrong[0][0] = 1
    print("   после wrong[0][0] = 1:", wrong)
    row_ids = {id(row) for row in wrong}
    print("   все строки — один объект:", len(row_ids))

    right = [[0] * 3 for _ in range(3)]
    right[0][0] = 1
    print("   генератор:", right)
    print(
        "   разные строки:",
        len({id(row) for row in right}),
    )


def demo_copies() -> None:
    """Показывает псевдоним, поверхностную и глубокую копии."""
    original = [[1, 2], [3, 4]]
    alias = original
    shallow = original.copy()
    sliced = original[:]
    deep = copy.deepcopy(original)

    original[0][0] = 99
    print("2. Псевдоним и копии после original[0][0] = 99:")
    print("   alias:   ", alias)
    print("   shallow: ", shallow)
    print("   slice:   ", sliced)
    print("   deepcopy:", deep)
    print("   alias is original:", alias is original)
    print("   shallow is original:", shallow is original)
    print("   shallow[0] is original[0]:", shallow[0] is original[0])
    print("   deep[0] is original[0]:", deep[0] is original[0])


def main() -> None:
    """Запускает обе демонстрации."""
    demo_matrix()
    print()
    demo_copies()


if __name__ == "__main__":
    main()
