"""Тесты публичного API пакета src."""

import src


def test_package_exports() -> None:
    for name in src.__all__:
        assert hasattr(src, name)
