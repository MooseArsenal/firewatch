"""
A small, safe Sigma evaluator.

FireWatch does not convert rules to a SIEM query language; it *runs* them
against sample events so a detection can be tested like code. This module
parses a Sigma rule (YAML), validates it, and evaluates its detection logic
against a flat event (a mapping of field name -> value).

Supported:
  * selections as a mapping (all fields must match), a list of mappings (any
    one must match), or a list of keywords (any keyword found in any value)
  * value lists (any value matches; all values with the ``all`` modifier)
  * wildcards ``*`` and ``?`` in plain values, case-insensitive by default
  * modifiers: contains, startswith, endswith, all, re, cased, exists, cidr
  * conditions: and / or / not, parentheses, ``1 of``, ``all of``, ``them``,
    and name patterns such as ``selection_*``

Not supported, and rejected with a clear message rather than silently ignored:
aggregations and correlations (``| count() ...``, ``near``), and the
base64/utf16/windash value transforms.

Rules are untrusted input (they are typed or uploaded by users), so:
  * YAML is parsed with the safe loader and size-capped,
  * nesting, counts and string lengths are bounded,
  * regular expressions are length-limited, may not use backreferences or
    lookaround, and every match runs under a hard time limit (the ``regex``
    library's timeout), so a pathological pattern fails the test run instead
    of hanging the server; the text they run against is capped too.
"""
from __future__ import annotations

import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Iterable

import regex
import yaml

MAX_RULE_BYTES = 32_000
MAX_SELECTIONS = 40
MAX_FIELDS_PER_SELECTION = 40
MAX_VALUES_PER_FIELD = 200
MAX_VALUE_LEN = 1_000
MAX_REGEX_LEN = 300
MAX_CONDITION_LEN = 600
MAX_EVENT_VALUE_LEN = 8_000
REGEX_TIMEOUT_SECONDS = 0.05

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_TECH_TAG_RE = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.I)
_LEVELS = ("informational", "low", "medium", "high", "critical")
_STATUSES = ("stable", "test", "experimental", "deprecated", "unsupported")
_MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cased", "exists", "cidr"}
_UNSUPPORTED_MODIFIERS = {
    "base64", "base64offset", "utf16", "utf16le", "utf16be", "wide", "windash",
    "lt", "lte", "gt", "gte", "fieldref", "expand",
}


class SigmaError(ValueError):
    """The rule is not valid Sigma, or uses something FireWatch cannot run."""


# ── rule model ───────────────────────────────────────────────────

@dataclass
class FieldTest:
    field: str | None            # None = keyword search across every value
    modifiers: tuple[str, ...]
    values: tuple[Any, ...]
    _compiled: tuple[Any, ...] = ()
    _nets: tuple[Any, ...] = ()


@dataclass
class Selection:
    name: str
    # A list of alternatives; each alternative is a list of tests that must
    # all hold. A mapping selection has exactly one alternative.
    alternatives: list[list[FieldTest]]


@dataclass
class Rule:
    title: str
    rule_id: str
    status: str
    level: str
    description: str
    author: str
    tags: list[str]
    techniques: list[str]
    logsource: dict[str, str]
    falsepositives: list[str]
    selections: dict[str, Selection]
    condition: str
    _ast: Any = field(default=None, repr=False)

    def summary(self) -> dict:
        return {
            "title": self.title, "rule_id": self.rule_id, "status": self.status,
            "level": self.level, "description": self.description, "author": self.author,
            "tags": self.tags, "techniques": self.techniques, "logsource": self.logsource,
            "falsepositives": self.falsepositives, "condition": self.condition,
            "selections": sorted(self.selections),
        }


# ── parsing ──────────────────────────────────────────────────────

def _str(value: Any, what: str, max_len: int = MAX_VALUE_LEN, required: bool = False) -> str:
    if value is None:
        if required:
            raise SigmaError(f"{what} is required")
        return ""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise SigmaError(f"{what} must be text")
    text = str(value).strip()
    if required and not text:
        raise SigmaError(f"{what} is required")
    if len(text) > max_len:
        raise SigmaError(f"{what} is too long (max {max_len} characters)")
    return text


def _str_list(value: Any, what: str, max_items: int = 50) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (str, int, float)) and not isinstance(value, bool):
        value = [value]
    if not isinstance(value, list):
        raise SigmaError(f"{what} must be a list")
    if len(value) > max_items:
        raise SigmaError(f"{what} has too many entries (max {max_items})")
    return [_str(v, what, 300) for v in value]


class _NoAliasLoader(yaml.SafeLoader):
    """Safe loader that also refuses anchors/aliases, which are how a small
    YAML document expands into a huge one."""

    def compose_node(self, parent, index):
        if self.check_event(yaml.events.AliasEvent):
            raise SigmaError("YAML anchors and aliases are not allowed in rules")
        return super().compose_node(parent, index)


def _compile_regex(pattern: str, cased: bool):
    if len(pattern) > MAX_REGEX_LEN:
        raise SigmaError(f"regular expression is too long (max {MAX_REGEX_LEN} characters)")
    if re.search(r"\\\d", pattern) or "(?<" in pattern or "(?=" in pattern or "(?!" in pattern or "(?P=" in pattern:
        raise SigmaError("regular expressions may not use backreferences or lookaround")
    try:
        return regex.compile(pattern, 0 if cased else regex.IGNORECASE)
    except regex.error as exc:
        raise SigmaError(f"invalid regular expression: {exc}") from None


def _parse_field_test(key: Any, raw: Any) -> FieldTest:
    if not isinstance(key, str) or not key.strip():
        raise SigmaError("field names must be text")
    parts = key.split("|")
    name = parts[0].strip()
    if not name or len(name) > 120:
        raise SigmaError(f"bad field name: {key!r}")
    mods = tuple(m.strip().lower() for m in parts[1:])
    for m in mods:
        if m in _UNSUPPORTED_MODIFIERS:
            raise SigmaError(f"the '{m}' modifier is not supported by the FireWatch tester")
        if m not in _MODIFIERS:
            raise SigmaError(f"unknown modifier '{m}' on field '{name}'")
    if len(set(mods)) != len(mods):
        raise SigmaError(f"modifier repeated on field '{name}'")
    shape = [m for m in mods if m in ("contains", "startswith", "endswith", "re", "exists", "cidr")]
    if len(shape) > 1:
        raise SigmaError(f"field '{name}' combines modifiers that cannot be used together: {', '.join(shape)}")

    values = raw if isinstance(raw, list) else [raw]
    if not values:
        raise SigmaError(f"field '{name}' has an empty value list")
    if len(values) > MAX_VALUES_PER_FIELD:
        raise SigmaError(f"field '{name}' has too many values (max {MAX_VALUES_PER_FIELD})")
    clean: list[Any] = []
    for v in values:
        if isinstance(v, (dict, list)):
            raise SigmaError(f"field '{name}' has a nested value; values must be text, numbers or null")
        if v is None or isinstance(v, bool):
            clean.append(v)
        else:
            text = str(v)
            if len(text) > MAX_VALUE_LEN:
                raise SigmaError(f"a value for '{name}' is too long (max {MAX_VALUE_LEN} characters)")
            clean.append(text)

    compiled: tuple[Any, ...] = ()
    nets: tuple[Any, ...] = ()
    cased = "cased" in mods
    if "exists" in mods:
        if len(clean) != 1 or not isinstance(clean[0], bool):
            raise SigmaError(f"'{name}|exists' takes a single true or false")
    elif "re" in mods:
        compiled = tuple(_compile_regex(str(v), cased) for v in clean)
    elif "cidr" in mods:
        try:
            nets = tuple(ipaddress.ip_network(str(v), strict=False) for v in clean)
        except ValueError as exc:
            raise SigmaError(f"bad network in '{name}|cidr': {exc}") from None
    return FieldTest(field=name, modifiers=mods, values=tuple(clean), _compiled=compiled, _nets=nets)


def _parse_selection(name: str, raw: Any) -> Selection:
    if isinstance(raw, dict):
        alts_raw: list[Any] = [raw]
    elif isinstance(raw, list):
        alts_raw = raw
    else:
        raise SigmaError(f"selection '{name}' must be a mapping or a list")
    if not alts_raw:
        raise SigmaError(f"selection '{name}' is empty")
    if len(alts_raw) > MAX_VALUES_PER_FIELD:
        raise SigmaError(f"selection '{name}' has too many entries")

    alternatives: list[list[FieldTest]] = []
    keywords: list[str] = []
    for item in alts_raw:
        if isinstance(item, dict):
            if not item:
                raise SigmaError(f"selection '{name}' contains an empty mapping")
            if len(item) > MAX_FIELDS_PER_SELECTION:
                raise SigmaError(f"selection '{name}' has too many fields (max {MAX_FIELDS_PER_SELECTION})")
            alternatives.append([_parse_field_test(k, v) for k, v in item.items()])
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
            text = str(item)
            if not text or len(text) > MAX_VALUE_LEN:
                raise SigmaError(f"selection '{name}' has an empty or over-long keyword")
            keywords.append(text)
        else:
            raise SigmaError(f"selection '{name}' mixes value types it cannot use")
    if keywords:
        alternatives.append([FieldTest(field=None, modifiers=("contains",), values=tuple(keywords))])
    return Selection(name=name, alternatives=alternatives)


def parse_rule(text: str) -> Rule:
    """Parse and validate a Sigma rule. Raises SigmaError with a message meant
    to be shown to the rule's author."""
    if not isinstance(text, str) or not text.strip():
        raise SigmaError("the rule is empty")
    if len(text.encode("utf-8", "replace")) > MAX_RULE_BYTES:
        raise SigmaError(f"the rule is too large (max {MAX_RULE_BYTES // 1000} kB)")
    try:
        docs = list(yaml.load_all(text, Loader=_NoAliasLoader))  # noqa: S506 - a SafeLoader subclass
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark is not None else ""
        raise SigmaError(f"not valid YAML{where}: {getattr(exc, 'problem', None) or 'syntax error'}") from None
    docs = [d for d in docs if d is not None]
    if len(docs) != 1:
        raise SigmaError("a rule must be exactly one YAML document (rule collections are not supported)")
    doc = docs[0]
    if not isinstance(doc, dict):
        raise SigmaError("a rule must be a YAML mapping")
    if "correlation" in doc or doc.get("action"):
        raise SigmaError("correlation rules and rule collections are not supported by the FireWatch tester")

    title = _str(doc.get("title"), "title", 200, required=True)
    status = _str(doc.get("status"), "status", 30).lower() or "experimental"
    if status not in _STATUSES:
        raise SigmaError(f"status must be one of: {', '.join(_STATUSES)}")
    level = _str(doc.get("level"), "level", 30).lower() or "medium"
    if level not in _LEVELS:
        raise SigmaError(f"level must be one of: {', '.join(_LEVELS)}")
    tags = [t.lower() for t in _str_list(doc.get("tags"), "tags")]
    techniques: list[str] = []
    for t in tags:
        m = _TECH_TAG_RE.match(t)
        if m and m.group(1).upper() not in techniques:
            techniques.append(m.group(1).upper())

    logsource_raw = doc.get("logsource") or {}
    if not isinstance(logsource_raw, dict):
        raise SigmaError("logsource must be a mapping")
    logsource = {k: _str(logsource_raw.get(k), f"logsource.{k}", 80)
                 for k in ("category", "product", "service") if logsource_raw.get(k) is not None}

    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise SigmaError("detection is required and must be a mapping")
    if "timeframe" in detection:
        raise SigmaError("timeframe (aggregation over time) is not supported by the FireWatch tester")
    condition_raw = detection.get("condition")
    if isinstance(condition_raw, list):
        raise SigmaError("a list of conditions is not supported; write one condition")
    condition = _str(condition_raw, "detection.condition", MAX_CONDITION_LEN, required=True)
    if "|" in condition:
        raise SigmaError("aggregation conditions (| count, | near ...) are not supported by the FireWatch tester")

    selections: dict[str, Selection] = {}
    for name, raw in detection.items():
        if name == "condition":
            continue
        if not isinstance(name, str) or not _NAME_RE.match(name):
            raise SigmaError(f"bad selection name: {name!r} (letters, digits and underscores only)")
        selections[name] = _parse_selection(name, raw)
    if not selections:
        raise SigmaError("detection needs at least one selection")
    if len(selections) > MAX_SELECTIONS:
        raise SigmaError(f"too many selections (max {MAX_SELECTIONS})")

    rule = Rule(
        title=title, rule_id=_str(doc.get("id"), "id", 80), status=status, level=level,
        description=_str(doc.get("description"), "description", 2000),
        author=_str(doc.get("author"), "author", 200), tags=tags, techniques=techniques,
        logsource=logsource, falsepositives=_str_list(doc.get("falsepositives"), "falsepositives"),
        selections=selections, condition=condition,
    )
    rule._ast = _parse_condition(condition, set(selections))
    return rule


# ── condition parser ─────────────────────────────────────────────

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z_][A-Za-z0-9_*]*|\d+)")


def _tokenize(condition: str) -> list[str]:
    tokens, pos = [], 0
    while pos < len(condition):
        if condition[pos:].strip() == "":
            break
        m = _TOKEN_RE.match(condition, pos)
        if not m:
            raise SigmaError(f"condition: unexpected text at '{condition[pos:pos + 20].strip()}'")
        tokens.append(m.group(1))
        pos = m.end()
    return tokens


def _parse_condition(condition: str, names: set[str]):
    tokens = _tokenize(condition)
    if not tokens:
        raise SigmaError("condition is empty")
    pos = 0
    depth = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def take() -> str:
        nonlocal pos
        tok = tokens[pos]
        pos += 1
        return tok

    def resolve(pattern: str) -> list[str]:
        if pattern == "them":
            return sorted(names)
        if "*" in pattern:
            found = sorted(n for n in names if fnmatch.fnmatchcase(n, pattern))
            if not found:
                raise SigmaError(f"condition: no selection matches '{pattern}'")
            return found
        if pattern not in names:
            raise SigmaError(f"condition refers to '{pattern}', which is not a selection")
        return [pattern]

    def parse_or():
        node = parse_and()
        while (peek() or "").lower() == "or":
            take()
            node = ("or", node, parse_and())
        return node

    def parse_and():
        node = parse_not()
        while (peek() or "").lower() == "and":
            take()
            node = ("and", node, parse_not())
        return node

    def parse_not():
        if (peek() or "").lower() == "not":
            take()
            return ("not", parse_not())
        return parse_atom()

    def parse_atom():
        nonlocal depth
        tok = peek()
        if tok is None:
            raise SigmaError("condition ends unexpectedly")
        low = tok.lower()
        if tok == "(":
            depth += 1
            if depth > 20:
                raise SigmaError("condition is nested too deeply")
            take()
            node = parse_or()
            if peek() != ")":
                raise SigmaError("condition: missing ')'")
            take()
            depth -= 1
            return node
        if low in ("1", "all", "any") and (tokens[pos + 1].lower() if pos + 1 < len(tokens) else "") == "of":
            take()
            take()
            target = peek()
            if target is None or target in ("(", ")"):
                raise SigmaError("condition: 'of' must be followed by a selection name, a pattern or 'them'")
            take()
            return ("all_of" if low == "all" else "any_of", resolve(target))
        if tok.isdigit():
            raise SigmaError("condition: only '1 of' and 'all of' are supported")
        if low in ("and", "or", ")"):
            raise SigmaError(f"condition: unexpected '{tok}'")
        take()
        if "*" in tok:
            raise SigmaError(f"condition: '{tok}' is a pattern; use '1 of {tok}' or 'all of {tok}'")
        return ("sel", resolve(tok)[0])

    ast = parse_or()
    if pos != len(tokens):
        raise SigmaError(f"condition: unexpected '{tokens[pos]}'")
    return ast


# ── evaluation ───────────────────────────────────────────────────

def _text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (list, tuple)):
        value = " ".join(str(v) for v in value)
    return str(value)[:MAX_EVENT_VALUE_LEN]


def _wild_match(pattern: str, text: str, cased: bool) -> bool:
    if not cased:
        pattern, text = pattern.lower(), text.lower()
    if "*" not in pattern and "?" not in pattern:
        return pattern == text
    # fnmatch also treats [ ] as a character class, which Sigma does not.
    return re.fullmatch("".join(".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern),
                        text, re.DOTALL) is not None


def _value_matches(test: FieldTest, index: int, text: str) -> bool:
    mods = test.modifiers
    cased = "cased" in mods
    value = test.values[index]
    if "re" in mods:
        try:
            return test._compiled[index].search(text, timeout=REGEX_TIMEOUT_SECONDS) is not None
        except TimeoutError:
            raise SigmaError(
                f"the regular expression on '{test.field}' took too long to run; simplify it"
            ) from None
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(text.strip()) in test._nets[index]
        except ValueError:
            return False
    if value is None:
        return text == ""
    needle = "true" if value is True else "false" if value is False else str(value)
    hay = text
    if not cased:
        needle, hay = needle.lower(), hay.lower()
    if "contains" in mods:
        return _wild_match(f"*{needle}*", hay, True)
    if "startswith" in mods:
        return _wild_match(f"{needle}*", hay, True)
    if "endswith" in mods:
        return _wild_match(f"*{needle}", hay, True)
    return _wild_match(needle, hay, True)


def _lookup(event: dict[str, Any], name: str) -> tuple[bool, Any]:
    if name in event:
        return True, event[name]
    low = name.lower()
    for k, v in event.items():
        if isinstance(k, str) and k.lower() == low:
            return True, v
    return False, None


def _test_holds(test: FieldTest, event: dict[str, Any]) -> bool:
    if test.field is None:  # keywords: any keyword in any value
        hay = [_text(v) for v in event.values()]
        return any(any(_value_matches(test, i, h) for h in hay) for i in range(len(test.values)))
    present, raw = _lookup(event, test.field)
    if "exists" in test.modifiers:
        return present == bool(test.values[0])
    if not present:
        # A null value means "field absent or empty".
        return any(v is None for v in test.values) and "all" not in test.modifiers
    text = _text(raw)
    results = (_value_matches(test, i, text) for i in range(len(test.values)))
    return all(results) if "all" in test.modifiers else any(results)


def _selection_holds(sel: Selection, event: dict[str, Any]) -> bool:
    return any(all(_test_holds(t, event) for t in alt) for alt in sel.alternatives)


def evaluate(rule: Rule, event: dict[str, Any]) -> tuple[bool, list[str]]:
    """Run the rule against one event. Returns (fired, selections that matched)."""
    if not isinstance(event, dict):
        return False, []
    cache: dict[str, bool] = {}

    def sel(name: str) -> bool:
        if name not in cache:
            cache[name] = _selection_holds(rule.selections[name], event)
        return cache[name]

    def walk(node) -> bool:
        kind = node[0]
        if kind == "sel":
            return sel(node[1])
        if kind == "not":
            return not walk(node[1])
        if kind == "and":
            return walk(node[1]) and walk(node[2])
        if kind == "or":
            return walk(node[1]) or walk(node[2])
        if kind == "any_of":
            return any(sel(n) for n in node[1])
        if kind == "all_of":
            return all(sel(n) for n in node[1])
        raise SigmaError("internal: unknown condition node")

    fired = walk(rule._ast)
    # Report every selection's state, not only those the short-circuit reached.
    matched = sorted(n for n in rule.selections if sel(n))
    return fired, matched


def evaluate_many(rule: Rule, events: Iterable[tuple[str, dict[str, Any]]]) -> dict[str, tuple[bool, list[str]]]:
    return {eid: evaluate(rule, ev) for eid, ev in events}
