"""Тесты точки входа пакета."""

import pytest

import pwdchecker.cli as cli


def test_main_runs_ui(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[object] = []

    class FakeUI:
        def __init__(self, analyzer: object, reporter: object) -> None:
            calls.append((analyzer, reporter))

        def run(self) -> None:
            calls.append("run")

    monkeypatch.setattr(cli, "UserInterface", FakeUI)

    cli.main()

    assert len(calls) == 2
    assert calls[-1] == "run"
