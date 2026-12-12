"""Тесты построителя отчётов."""

import json

import pytest

from pwdchecker.models import AnalysisResult, ComplexityReport
from pwdchecker.report_builder import ReportBuilder


def make_result(verdict: str = "weak") -> AnalysisResult:
    return AnalysisResult(
        password_length=8,
        entropy_bits=37.63,
        in_dictionary=(verdict == "weak"),
        is_leet_variant=False,
        complexity=ComplexityReport(8, 1, False),
        verdict=verdict,
    )


@pytest.mark.parametrize(
    ("verdict", "label"),
    [("weak", "СЛАБЫЙ"), ("medium", "СРЕДНИЙ"), ("strong", "НАДЁЖНЫЙ")],
)
def test_console_verdict(verdict: str, label: str) -> None:
    text = ReportBuilder().build_console(make_result(verdict))
    assert label in text


def test_console_recommendation() -> None:
    assert "Рекомендация" in ReportBuilder().build_console(make_result("weak"))
    assert "Рекомендация" in ReportBuilder().build_console(make_result("medium"))
    assert "Рекомендация" not in ReportBuilder().build_console(make_result("strong"))


def test_json_roundtrip() -> None:
    data = json.loads(ReportBuilder().build_json(make_result("weak")))
    assert data["verdict"] == "weak"
    assert data["entropy_bits"] == 37.63
    assert data["complexity"]["length"] == 8


def test_console_bad_type() -> None:
    with pytest.raises(TypeError):
        ReportBuilder().build_console("not a result")


def test_json_bad_type() -> None:
    with pytest.raises(TypeError):
        ReportBuilder().build_json(None)
