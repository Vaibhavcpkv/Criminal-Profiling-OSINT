"""
Unit tests for modules.timeline_generator helper functions (pure, no DB).
"""

import pytest

from modules.timeline_generator import (
    _format_extra_json_snippet,
    _format_finding_value,
    _humanize_type,
    _safe_confidence,
)


class TestHumanizeType:
    def test_known_type(self):
        # email_match is in the friendly labels dict
        assert _humanize_type("email_match") == "Email Correlation"

    def test_unknown_type_returns_raw(self):
        assert _humanize_type("some_random_type") == "some_random_type"

    def test_none_returns_unknown(self):
        assert _humanize_type(None) == "Unknown"

    def test_empty_returns_unknown(self):
        assert _humanize_type("") == "Unknown"


class TestSafeConfidence:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("high", "high"),
            ("HIGH", "high"),
            ("medium", "medium"),
            ("low", "low"),
            ("bogus", "low"),
            (None, "low"),
            (0.7, "low"),
        ],
    )
    def test_normalisation(self, raw, expected):
        assert _safe_confidence(raw) == expected


class TestFormatFindingValue:
    def test_empty_value_returns_empty(self):
        assert _format_finding_value("", "any") == ""

    def test_escapes_html(self):
        result = _format_finding_value("<b>hi</b>", "generic")
        assert "<b>" not in result
        assert "&lt;b&gt;" in result

    def test_short_value_returned_as_is(self):
        result = _format_finding_value("hello world", "generic")
        assert result == "hello world"

    def test_very_long_value_truncated_with_toggle(self):
        long = "A" * 500
        result = _format_finding_value(long, "generic")
        assert "show more" in result

    def test_multiline_renders_as_html_block(self):
        val = "TITLE:\nvalue1\nvalue2"
        result = _format_finding_value(val, "phone_report")
        assert "<strong" in result  # section heading becomes a strong element


class TestFormatExtraJsonSnippet:
    def test_none_returns_empty(self):
        assert _format_extra_json_snippet(None) == ""

    def test_non_dict_returns_empty(self):
        assert _format_extra_json_snippet("string") == ""
        assert _format_extra_json_snippet([1, 2]) == ""

    def test_dict_renders_keys(self):
        result = _format_extra_json_snippet({"fraud_score": 85, "country": "US"})
        assert "Fraud Score" in result
        assert "85" in result

    def test_skips_underscore_keys(self):
        result = _format_extra_json_snippet({"_internal": "hidden", "real_key": "shown"})
        assert "hidden" not in result
        assert "shown" in result

    def test_skips_complex_values(self):
        # Lists and dicts are skipped — only scalar values
        result = _format_extra_json_snippet(
            {
                "simple": "yes",
                "list_val": [1, 2, 3],
                "dict_val": {"a": 1},
            }
        )
        assert "yes" in result

    def test_truncates_very_long_strings(self):
        result = _format_extra_json_snippet({"key": "X" * 500})
        # Truncation adds "..."
        assert "..." in result
