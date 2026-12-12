"""Тесты публичного API пакета pwdchecker."""

import pwdchecker


def test_package_exports() -> None:
    for name in pwdchecker.__all__:
        assert hasattr(pwdchecker, name)


def test_package_version() -> None:
    assert pwdchecker.__version__ == "1.0.0"
