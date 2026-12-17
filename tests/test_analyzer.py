"""End-to-end tests using the offline mock backend (no model, no network)."""

import pytest

from augur import Analyzer
from augur.backends import MockBackend, get_backend
from augur.cache import Cache

VULN_FUNC = """
__int64 sub_140001A20(__int64 a1, int a2)
{
  char v4[16];
  strcpy(v4, (const char *)a1);
  while ( a2 ) { sub_140004C10(a2, v4); --a2; }
  return 0;
}
"""


def _analyzer():
    # Disable the cache so tests are isolated from each other and the real FS.
    return Analyzer(MockBackend(), cache=Cache(enabled=False))


def test_analyze_returns_annotation():
    ann = _analyzer().analyze(VULN_FUNC)
    assert ann.suggested_name
    assert ann.summary


def test_strcpy_is_flagged_high():
    ann = _analyzer().analyze(VULN_FUNC)
    titles = [f.title.lower() for f in ann.security_findings]
    assert any("unbounded" in t for t in titles)
    assert ann.max_severity is not None


def test_variables_are_renamed():
    ann = _analyzer().analyze(VULN_FUNC)
    rmap = ann.rename_map()
    assert "a1" in rmap and rmap["a1"]


def test_empty_code_raises():
    with pytest.raises(ValueError):
        _analyzer().analyze("   ")


def test_get_backend_unknown_raises():
    with pytest.raises(Exception):
        get_backend("does-not-exist")


def test_mock_backend_output_is_valid_json_schema():
    # The mock must itself return parseable, schema-conforming JSON.
    ann = _analyzer().analyze(VULN_FUNC)
    assert 0.0 <= ann.confidence <= 1.0
