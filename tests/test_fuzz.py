"""Property-based fuzzing of the hostile-input parsers.

The scanners parse attacker-shaped bytes from a memory image; parsing must
never raise, whatever the field types and nesting.  These properties would
have caught the "request":"x" AttributeError and "headers":null TypeError
automatically.  Run with `.venv/bin/python -m pytest tests/test_fuzz.py`.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "plugins"))

from hypothesis import given, settings, strategies as st

from glasshouse.parsers import cdp, mcp, playwright
from glasshouse.parsers.jsonstream import JsonObjectFinder, depth_ok, MAX_DEPTH

MESSAGES = (
    "Page.navigate", "Storage.getCookies", "Input.insertText", "Runtime.evaluate",
    "Network.requestWillBeSent", "Network.responseReceivedExtraInfo",
    "Target.sendMessageToTarget", "Page.frameNavigated", "Inspector.detached",
)

json_values = st.recursive(
    st.none() | st.booleans() | st.integers() | st.text(max_size=40),
    lambda children: st.lists(children, max_size=4) | st.dictionaries(st.text(max_size=12), children, max_size=4),
    max_leaves=12,
)


@st.composite
def cdp_like(draw):
    """A CDP-shaped dict whose fields can be arbitrarily hostile."""
    obj = draw(st.dictionaries(st.text(max_size=12), json_values, max_size=6))
    obj["method"] = draw(st.sampled_from(MESSAGES) | st.text(max_size=30))
    if draw(st.booleans()):
        obj["id"] = draw(st.integers(min_value=0, max_value=10**6) | json_values)
    if draw(st.booleans()):
        obj["params"] = draw(st.dictionaries(st.text(max_size=12), json_values, max_size=6))
    return obj


@settings(max_examples=200, deadline=None)
@given(obj=cdp_like())
def test_cdp_parse_never_raises(obj):
    cdp.parse(obj)
    cdp.parse(obj, redact=False)


@settings(max_examples=150, deadline=None)
@given(obj=json_values)
def test_response_and_mcp_parsers_never_raise(obj):
    cdp.responses.parse(obj)
    mcp.parse(obj)
    playwright.parse(obj)


@settings(max_examples=150, deadline=None)
@given(data=st.binary(max_size=2048), pos=st.integers(min_value=0, max_value=4096))
def test_object_finder_never_raises(data, pos):
    finder = JsonObjectFinder(data)
    finder.find(pos)
    finder.find(pos, levels=1)


@settings(max_examples=25, deadline=None)
@given(depth=st.integers(min_value=MAX_DEPTH + 1, max_value=400), junk=st.binary(max_size=32))
def test_depth_cap_is_enforced_for_any_nesting(depth, junk):
    # Whatever the local JSON decoder does with deep nesting, the finder's
    # verdict is fixed: too deep is not a message.
    nested = {"id": 1, "method": "Page.navigate", "params": {}}
    node = nested["params"]
    for _ in range(depth):
        node["x"] = {}
        node = node["x"]
    assert not depth_ok(nested, MAX_DEPTH)
    blob = junk + b'{"id":1,"method":"Page.navigate","params":' + b'{"x":' * depth + b"0" + b"}" * depth + b"}" + junk
    # and a scan over it never raises and never reports the deep message:
    from glasshouse.parsers.scan import MemoryScanner, Region
    hits = list(MemoryScanner(lambda o, n: blob[o:o + n], [Region(0, len(blob))]).scan())
    assert all(hit.action.method != "Page.navigate" for hit in hits)
