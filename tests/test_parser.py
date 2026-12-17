"""Tests for the lenient model-output parser."""

import pytest

from augur.models import Severity
from augur.parser import ParseError, parse_annotation


def test_plain_json():
    ann = parse_annotation('{"suggested_name": "foo", "confidence": 0.9}')
    assert ann.suggested_name == "foo"
    assert ann.confidence == 0.9


def test_json_wrapped_in_markdown_fence():
    text = "Sure, here it is:\n```json\n{\"suggested_name\": \"bar\"}\n```\nhope that helps"
    ann = parse_annotation(text)
    assert ann.suggested_name == "bar"


def test_missing_fields_get_safe_defaults():
    ann = parse_annotation("{}")
    assert ann.suggested_name == "unknown_function"
    assert ann.parameters == []
    assert ann.security_findings == []


def test_findings_and_severity_coercion():
    text = """{
      "suggested_name": "parse",
      "security_findings": [
        {"severity": "HIGH", "title": "overflow", "detail": "d", "cwe": "CWE-120"},
        {"severity": "banana", "title": "weird", "detail": "d"}
      ]
    }"""
    ann = parse_annotation(text)
    assert ann.max_severity == Severity.HIGH
    # unknown severity falls back to INFO rather than raising
    assert any(f.severity == Severity.INFO for f in ann.security_findings)


def test_confidence_is_clamped():
    assert parse_annotation('{"confidence": 5}').confidence == 1.0
    assert parse_annotation('{"confidence": -3}').confidence == 0.0


def test_no_json_raises():
    with pytest.raises(ParseError):
        parse_annotation("the model refused and wrote only prose")


def test_brace_inside_string_does_not_confuse_parser():
    ann = parse_annotation('{"summary": "uses a struct { } literal", "suggested_name": "x"}')
    assert ann.suggested_name == "x"
    assert "struct" in ann.summary
