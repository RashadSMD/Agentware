"""Unit tests for agent.log_parser."""

from pathlib import Path

from agent.log_parser import clean_log_line, parse_log

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


def test_clean_log_line_strips_ansi_and_timestamp() -> None:
    """ANSI codes and leading GitHub timestamps should be stripped while keeping indentation."""
    raw = "2026-11-27T15:01:10.5170000Z \x1b[1m\x1b[31mE       assert 7 == 12\x1b[0m"
    assert clean_log_line(raw) == "E       assert 7 == 12"


def test_parse_pytest_fail_fixture() -> None:
    """Fixture pytest_fail.log should extract failed tests, E lines, and pre-summary excerpt."""
    raw = (FIXTURES_DIR / "pytest_fail.log").read_text(encoding="utf-8")
    parsed = parse_log(raw)

    assert parsed.is_pytest is True
    assert len(parsed.failed_tests) == 2
    assert parsed.failed_tests[0].test_id == "tests/test_calculator.py::test_multiply"
    assert parsed.failed_tests[0].message == "assert 7 == 12"
    assert parsed.failed_tests[1].test_id == "tests/test_calculator.py::test_divide_by_zero"
    assert "DID NOT RAISE" in parsed.failed_tests[1].message

    assert any("E       assert 7 == 12" in line for line in parsed.assertion_lines)
    assert any("DID NOT RAISE" in line for line in parsed.assertion_lines)

    # No timestamps or ANSI escape bytes remain in excerpt lines.
    for line in parsed.excerpt_lines:
        assert "\x1b" not in line
        assert not line.startswith("2026-11-27T")

    # Excerpt stops before the short test summary info section.
    assert not any("short test summary info" in line for line in parsed.excerpt_lines)
    assert len(parsed.excerpt_lines) <= 40


def test_parse_non_pytest_log_falls_back_to_last_40_lines() -> None:
    """Non-pytest logs should fall back to the last 40 cleaned lines."""
    lines = [
        f"2026-11-27T15:00:{i:02d}.0000000Z build step line {i}"
        for i in range(60)
    ]
    parsed = parse_log("\n".join(lines), max_excerpt_lines=40)

    assert parsed.is_pytest is False
    assert parsed.failed_tests == ()
    assert parsed.assertion_lines == ()
    assert len(parsed.excerpt_lines) == 40
    assert parsed.excerpt_lines[0] == "build step line 20"
    assert parsed.excerpt_lines[-1] == "build step line 59"
