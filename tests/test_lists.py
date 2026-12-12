"""Тесты копирования списков: псевдонимы, срезы, deepcopy, матрицы."""

import copy


def test_matrix_multiplication_shares_rows() -> None:
    matrix = [[0] * 3] * 3
    matrix[0][0] = 1
    assert matrix == [[1, 0, 0], [1, 0, 0], [1, 0, 0]]
    assert len({id(row) for row in matrix}) == 1


def test_matrix_comprehension_creates_independent_rows() -> None:
    matrix = [[0] * 3 for _ in range(3)]
    matrix[0][0] = 1
    assert matrix == [[1, 0, 0], [0, 0, 0], [0, 0, 0]]
    assert len({id(row) for row in matrix}) == 3


def test_assignment_creates_alias() -> None:
    original = [1, 2]
    alias = original
    alias.append(3)
    assert original == [1, 2, 3]
    assert alias is original


def test_shallow_copy_is_new_list() -> None:
    original = [1, 2]
    shallow = original.copy()
    assert shallow is not original
    shallow.append(3)
    assert original == [1, 2]


def test_slice_is_shallow_copy() -> None:
    original = [1, 2]
    sliced = original[:]
    assert sliced == original
    assert sliced is not original


def test_shallow_copy_shares_nested_objects() -> None:
    original = [[1], [2]]
    shallow = original.copy()
    original[0].append(9)
    assert shallow[0] == [1, 9]
    assert shallow[0] is original[0]


def test_deepcopy_copies_nested_objects() -> None:
    original = [[1], [2]]
    deep = copy.deepcopy(original)
    original[0].append(9)
    assert deep[0] == [1]
    assert deep[0] is not original[0]
