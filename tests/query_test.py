"""Tests for api_query.py (advanced query tools).

Stubs IDA modules and loads the source via exec.
"""
import importlib.util
import json
import re
import os
import sys
import types

# =========================================================================
# Stub IDA modules — coherent fake world
# =========================================================================

ida_auto = types.ModuleType("ida_auto")
ida_auto.auto_wait = lambda: None
sys.modules["ida_auto"] = ida_auto

idaapi = types.ModuleType("idaapi")
idaapi.BADADDR = -1
idaapi.fl_CF = 16
idaapi.fl_CN = 17
sys.modules["idaapi"] = idaapi


class FakeFunc:
    def __init__(self, start, end):
        self.start_ea = start
        self.end_ea = end


_FUNCS = {0x1000: FakeFunc(0x1000, 0x1100),   # main, size 0x100
          0x2000: FakeFunc(0x2000, 0x2020),   # helper, size 0x20
          0x3000: FakeFunc(0x3000, 0x3500)}   # bigfunc, size 0x500, typed
_FUNC_NAMES = {0x1000: "main", 0x2000: "helper", 0x3000: "bigfunc"}

idaapi.get_func = lambda ea: _FUNCS.get(ea)
idaapi.get_name = lambda ea: _FUNC_NAMES.get(ea, "")

ida_funcs = types.ModuleType("ida_funcs")
ida_funcs.get_func = lambda ea: _FUNCS.get(ea)
ida_funcs.get_func_name = lambda ea: _FUNC_NAMES.get(ea)
sys.modules["ida_funcs"] = ida_funcs

ida_nalt = types.ModuleType("ida_nalt")
ida_nalt.get_tinfo = lambda tif, ea: ea == 0x3000
ida_nalt.STRTYPE_C = 0
_IMPORTS = [("kernel32", [(0x5000, "CreateFileW", 1)]),
            ("ws2_32", [(0x5008, "send", 2)])]
ida_nalt.get_import_module_qty = lambda: len(_IMPORTS)
ida_nalt.get_import_module_name = lambda i: _IMPORTS[i][0]


def _fake_enum(i, cb):
    for ea, name, ordinal in _IMPORTS[i][1]:
        cb(ea, name, ordinal)
    return True


ida_nalt.enum_import_names = _fake_enum
sys.modules["ida_nalt"] = ida_nalt

ida_segment = types.ModuleType("ida_segment")


class FakeSeg:
    def __init__(self, name):
        self._name = name


_SEG_BY_EA = {0x1000: ".text", 0x2000: ".text", 0x3000: ".text",
              0x4000: ".rdata", 0x4010: ".rdata", 0x6000: ".data"}
ida_segment.getseg = lambda ea: FakeSeg(_SEG_BY_EA.get(ea, "")) if ea in _SEG_BY_EA else None
ida_segment.get_segm_name = lambda seg: seg._name
sys.modules["ida_segment"] = ida_segment

ida_typeinf = types.ModuleType("ida_typeinf")
ida_typeinf.tinfo_t = type("tinfo_t", (), {})
sys.modules["ida_typeinf"] = ida_typeinf

ida_lines = types.ModuleType("ida_lines")
ida_lines.tag_remove = lambda s: s
_DISASM = {0x1000: "push rbp", 0x1001: "mov [rbp+buf], rax", 0x1002: "call helper"}
ida_lines.generate_disasm_line = lambda ea, flags: _DISASM.get(ea, "nop")
sys.modules["ida_lines"] = ida_lines

idautils = types.ModuleType("idautils")
idautils.Functions = lambda: iter([0x1000, 0x2000, 0x3000])
idautils.Names = lambda: iter([(0x1000, "main"), (0x2000, "helper"),
                               (0x3000, "bigfunc"), (0x6000, "g_config")])
idautils.FuncItems = lambda ea: iter([0x1000, 0x1001, 0x1002]) if ea == 0x1000 else iter([])


class FakeStr:
    def __init__(self, ea, value):
        self.ea = ea
        self._value = value
        self.length = len(value)

    def __str__(self):
        return self._value


idautils.Strings = lambda: iter([FakeStr(0x4000, "hello"), FakeStr(0x4010, "error: failed")])
sys.modules["idautils"] = idautils

# =========================================================================
# Load api_query.py
# =========================================================================

from _harness import RPC_STUB, SYNC_STUB, load  # noqa: E402
# regex_guard is IDA-free: api_query imports the real one (not stubbed).
mod = load("api_query", {
    "rpc": RPC_STUB,
    "sync": SYNC_STUB,
    "api_analysis": "import json as _json\n"
    "def resolve_addr(s):\n"
    "    try: return parse_addr(s), None\n"
    "    except ValueError as e: return None, _json.dumps({'error': str(e)})\n"
    "def paginate(rows, offset, count):\n"
    "    if count <= 0: count = len(rows)\n"
    "    return (rows[offset:offset + count],\n"
    "            offset + count if offset + count < len(rows) else None)\n"
    "def parse_addr(s):\n"
    "    s = str(s).strip()\n"
    "    if s.startswith('0x'): return int(s, 16)\n"
    "    try: return int(s)\n"
    "    except ValueError: pass\n"
    "    table = {'main': 0x1000}\n"
    "    if s in table: return table[s]\n"
    "    raise ValueError(f'Unknown: {s}')",
    "api_functions": "def _collect_frame_vars(func):\n"
    "    if func.start_ea == 0x1000:\n"
    "        return [{'name': 'buf', 'offset': -32, 'size': 64, 'type': 'local', 'type_info': None},\n"
    "                {'name': 'argc', 'offset': 8, 'size': 4, 'type': 'argument', 'type_info': 'int'}]\n"
    "    return []",
}, alias="query_test")
_rg = sys.modules["ida_mcp.regex_guard"]  # the real guard api_query imported

# =========================================================================
# Tests
# =========================================================================

# --- func_query ---
r = json.loads(mod.func_query())
assert r["total"] == 3, r
r = json.loads(mod.func_query(name_regex="^(main|helper)$"))
assert r["total"] == 2, r
r = json.loads(mod.func_query(min_size=0x100))
assert {f["name"] for f in r["data"]} == {"main", "bigfunc"}, r
r = json.loads(mod.func_query(max_size=0x20))
assert [f["name"] for f in r["data"]] == ["helper"], r
r = json.loads(mod.func_query(has_type="true"))
assert [f["name"] for f in r["data"]] == ["bigfunc"], r
r = json.loads(mod.func_query(has_type="false"))
assert r["total"] == 2, r
r = json.loads(mod.func_query(sort_by="size", descending=True))
assert r["data"][0]["name"] == "bigfunc", r
r = json.loads(mod.func_query(offset=0, limit=1))
assert r["next_offset"] == 1 and len(r["data"]) == 1, r
r = json.loads(mod.func_query(name_regex="(["))
assert "error" in r, r
print("func_query OK")

# --- entity_query: all kinds ---
r = json.loads(mod.entity_query(kind="functions"))
assert r["total"] == 3 and r["error"] is None, r
r = json.loads(mod.entity_query(kind="globals"))
assert r["total"] == 1 and r["data"][0]["name"] == "g_config", r
r = json.loads(mod.entity_query(kind="imports"))
assert r["total"] == 2, r
r = json.loads(mod.entity_query(kind="strings"))
assert r["total"] == 2, r
r = json.loads(mod.entity_query(kind="names"))
assert r["total"] == 4, r
r = json.loads(mod.entity_query(kind="bogus"))
assert "error" in r and r["error"], r
print("entity_query kinds OK")

# --- entity_query: filters ---
r = json.loads(mod.entity_query(kind="functions", filter="*func"))
assert r["total"] == 1 and r["data"][0]["name"] == "bigfunc", r
r = json.loads(mod.entity_query(kind="strings", filter="*error*"))
assert r["total"] == 1, r
r = json.loads(mod.entity_query(kind="imports", module="ws2*"))
assert r["total"] == 1 and r["data"][0]["imported_name"] == "send", r
r = json.loads(mod.entity_query(kind="functions", segment=".text"))
assert r["total"] == 3, r
r = json.loads(mod.entity_query(kind="functions", min_addr="0x2000"))
assert r["total"] == 2, r
r = json.loads(mod.entity_query(kind="functions", max_addr="0x2000"))
assert {f["name"] for f in r["data"]} == {"main", "helper"}, r
r = json.loads(mod.entity_query(kind="functions", fields="addr,name"))
assert set(r["data"][0].keys()) == {"addr", "name"}, r
r = json.loads(mod.entity_query(kind="functions", regex="["))
assert "error" in r and r["error"], r
print("entity_query filters OK")

# --- list_globals / imports_query ---
r = json.loads(mod.list_globals("*", 0, 100))
assert r["total"] == 1 and r["data"][0]["name"] == "g_config", r
r = json.loads(mod.list_globals("nomatch*", 0, 100))
assert r["total"] == 0, r
r = json.loads(mod.imports_query(filter="*send*"))
assert r["total"] == 1, r
r = json.loads(mod.imports_query(module="kernel32"))
assert r["data"][0]["imported_name"] == "CreateFileW", r
print("list_globals/imports_query OK")

# --- local variables ---
r = json.loads(mod.get_local_variable_by_name("0x1000", "buf"))
assert r["var"]["offset"] == -32 and r["var"]["type"] == "local", r
r = json.loads(mod.get_local_variable_by_name("0x1000", "nope"))
assert "error" in r, r
r = json.loads(mod.get_local_variable_by_name("0x9999", "buf"))
assert "error" in r, r
print("get_local_variable_by_name OK")

r = json.loads(mod.get_local_variable_references("0x1000", "buf"))
assert r["count"] == 1 and r["references"][0]["addr"] == "0x1001", r
r = json.loads(mod.get_local_variable_references("0x1000", "argc"))
assert r["count"] == 0, r
r = json.loads(mod.get_local_variable_references("0x1000", "nope"))
assert "error" in r, r
print("get_local_variable_references OK")

# --- client regexes: ReDoS-prone nested quantifiers are rejected ---
for bad in (r"(a+)+b", r"(\w*\s?)*$", r"(?:x|y+){2,}", r"((ab)*c)+"):
    try:
        _rg.compile_client_regex(bad)
        raise AssertionError(f"should reject {bad!r}")
    except re.error as e:
        assert "nested quantifiers" in str(e), (bad, e)
# Ambiguous alternation inside an unbounded repeat is exponential too, even
# without nested quantifiers. The parser often factors the common prefix and
# leaves an empty alternative behind: (a|aa)+ -> "a" + branch("", "a").
for bad in (r"(a|aa)+", r"(foo|foobar)+", r"(a|ab\d)+", r"(?:a?|b)+",
            r"(a|b|ab)+", r"(foo|foobar|baz)+",
            r"(?:[ab]x|[ac]x)+", r"(?:\dx|[0-9]x)+", r"(?:[ab]x|ax)+",
            r"(?:([ab])x|([ac])x)+"):
    try:
        _rg.compile_client_regex(bad)
        raise AssertionError(f"should reject ambiguous alternation {bad!r}")
    except re.error as e:
        assert "alternation" in str(e), (bad, e)
# An unbounded repeat whose iteration can consume a different number of
# characters admits exponential tilings of a failing subject even when every
# nested quantifier is optional (hi == 1) or the ambiguity hides in a
# class-led branch. These shapes used to pass the guard and freeze IDA.
for bad in (r"^(\d\d?)+", r"^(a\w?)+", r"^(a?a)+", r"^(\d|\w\w)+",
            r"(?:a?)+", r"(?:ab?)+"):
    try:
        _rg.compile_client_regex(bad)
        raise AssertionError(f"should reject variable-width repeat {bad!r}")
    except re.error as e:
        assert "variable-width" in str(e), (bad, e)
for good in (r"^sub_[0-9a-f]+$", r"(\d{1,3}\.){3}\d{1,3}", r"crypt|aes", r"(ab)+",
             r"x{2}(y{3}){4}", r"(ab|cd)+", r"(foo|bar)+",
             r"(ab|ac)+", r"(?:[ab]x|[cd]x)+", r"(?:[ab]x|[ac]y)+"):
    _rg.compile_client_regex(good)
if sys.version_info >= (3, 11):
    _rg.compile_client_regex(r"(?>a+)+b")
    _rg.compile_client_regex(r"(a+)++b")
try:
    _rg.compile_client_regex("a" * (_rg.MAX_PATTERN_LEN + 1))
    raise AssertionError("over-long pattern should be rejected")
except re.error:
    pass
r = json.loads(mod.func_query(name_regex=r"(a+)+b"))
assert "nested quantifiers" in r["error"], r
r = json.loads(mod.func_query(name_regex=r"^(\d\d?)+"))
assert "variable-width" in r["error"], r
r = json.loads(mod.entity_query(kind="strings", regex=r"(a+)+b"))
assert "nested quantifiers" in r["error"], r
r = json.loads(mod.entity_query(kind="strings", regex=r"^(a\w?)+"))
assert "variable-width" in r["error"], r
assert mod._match_glob("aaaa!", "/(a+)+b/") is False
print("client regex guard OK")

# Deep nesting: on 3.11 the regex parser overflows below MAX_PATTERN_LEN and
# the guard converts that into re.error; on 3.12+ the same pattern compiles
# fine, so "must be rejected" is an interpreter-specific expectation. What must
# hold everywhere is that no RecursionError escapes (that would be a -32603
# traceback) and the tools answer cleanly either way.
deep = "(" * 495 + "a" + ")" * 495
assert len(deep) <= _rg.MAX_PATTERN_LEN
deep_error = None
try:
    _rg.compile_client_regex(deep)
except RecursionError:
    raise AssertionError("RecursionError escaped compile_client_regex") from None
except re.error as exc:
    deep_error = exc
if sys.version_info < (3, 12):
    # The interpreter IDA bundles: this depth overflows, and the message must
    # say why instead of surfacing the parser's RecursionError.
    assert deep_error is not None, "3.11 should overflow at this depth"
    assert "nesting too deep" in str(deep_error), deep_error
for _query in (lambda: mod.func_query(name_regex=deep),
               lambda: mod.entity_query(kind="strings", regex=deep)):
    out = json.loads(_query())
    assert "Traceback" not in json.dumps(out), out
    if isinstance(out, dict):
        # either a clean error string or a normal payload (error: null)
        assert out.get("error") or "data" in out, out
print("deep-nesting regex handled without a traceback OK")

print("ALL QUERY TESTS PASSED")
