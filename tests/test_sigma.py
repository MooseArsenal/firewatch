import time

import pytest

from firewatch.sigma import SigmaError, evaluate, parse_rule


def rule(detection: str, extra: str = "") -> str:
    return f"title: t\n{extra}detection:\n{detection}"


def fires(detection: str, event: dict) -> bool:
    return evaluate(parse_rule(rule(detection)), event)[0]


def test_exact_match_is_case_insensitive():
    d = "  s:\n    User: 'Alice'\n  condition: s\n"
    assert fires(d, {"User": "alice"})
    assert not fires(d, {"User": "alice2"})


def test_field_name_lookup_is_case_insensitive():
    assert fires("  s:\n    commandline|contains: 'x'\n  condition: s\n", {"CommandLine": "axb"})


def test_cased_modifier():
    d = "  s:\n    User|cased: 'Alice'\n  condition: s\n"
    assert fires(d, {"User": "Alice"})
    assert not fires(d, {"User": "alice"})


@pytest.mark.parametrize("mod,value,text,expected", [
    ("contains", "enc", "powershell -enc AAA", True),
    ("contains", "enc", "powershell", False),
    ("startswith", "C:\\Win", "C:\\Windows\\x.exe", True),
    ("startswith", "Win", "C:\\Windows\\x.exe", False),
    ("endswith", "\\x.exe", "C:\\Windows\\x.exe", True),
    ("endswith", "\\y.exe", "C:\\Windows\\x.exe", False),
])
def test_string_modifiers(mod, value, text, expected):
    d = f"  s:\n    F|{mod}: '{value}'\n  condition: s\n"
    assert fires(d, {"F": text}) is expected


def test_wildcards():
    d = "  s:\n    F: 'a*c?e'\n  condition: s\n"
    assert fires(d, {"F": "abbbcde"})
    assert not fires(d, {"F": "abbbcdde"})


def test_brackets_are_literal_not_a_character_class():
    d = "  s:\n    F: 'a[bc]'\n  condition: s\n"
    assert fires(d, {"F": "a[bc]"})
    assert not fires(d, {"F": "ab"})


def test_value_list_is_or_and_all_is_and():
    any_ = "  s:\n    F|contains: ['one', 'two']\n  condition: s\n"
    all_ = "  s:\n    F|contains|all: ['one', 'two']\n  condition: s\n"
    assert fires(any_, {"F": "only one"})
    assert not fires(all_, {"F": "only one"})
    assert fires(all_, {"F": "one and two"})


def test_fields_in_a_selection_are_anded():
    d = "  s:\n    A: '1'\n    B: '2'\n  condition: s\n"
    assert fires(d, {"A": "1", "B": "2"})
    assert not fires(d, {"A": "1", "B": "3"})
    assert not fires(d, {"A": "1"})


def test_list_of_maps_is_or():
    d = "  s:\n    - A: '1'\n    - B: '2'\n  condition: s\n"
    assert fires(d, {"B": "2"})
    assert not fires(d, {"B": "3"})


def test_keywords_search_every_value():
    d = "  s:\n    - 'mimikatz'\n    - 'sekurlsa'\n  condition: s\n"
    assert fires(d, {"x": "run MIMIKATZ now"})
    assert not fires(d, {"x": "nothing"})


def test_regex_and_exists_and_cidr_and_null():
    assert fires("  s:\n    F|re: 'https?://'\n  condition: s\n", {"F": "see http://x"})
    assert fires("  s:\n    F|exists: true\n  condition: s\n", {"F": ""})
    assert not fires("  s:\n    F|exists: true\n  condition: s\n", {"G": "1"})
    assert fires("  s:\n    F|exists: false\n  condition: s\n", {"G": "1"})
    assert fires("  s:\n    ip|cidr: '10.0.0.0/8'\n  condition: s\n", {"ip": "10.2.3.4"})
    assert not fires("  s:\n    ip|cidr: '10.0.0.0/8'\n  condition: s\n", {"ip": "192.0.2.1"})
    assert not fires("  s:\n    ip|cidr: '10.0.0.0/8'\n  condition: s\n", {"ip": "not an ip"})
    assert fires("  s:\n    F: null\n  condition: s\n", {"G": "1"})
    assert fires("  s:\n    F: null\n  condition: s\n", {"F": ""})
    assert not fires("  s:\n    F: null\n  condition: s\n", {"F": "x"})


def test_numbers_compare_as_text():
    assert fires("  s:\n    EventID: 4624\n  condition: s\n", {"EventID": "4624"})
    assert fires("  s:\n    EventID: 4624\n  condition: s\n", {"EventID": 4624})


CONDITION_BASE = "  a:\n    A: '1'\n  b:\n    B: '1'\n  sel_x:\n    X: '1'\n  sel_y:\n    Y: '1'\n"


@pytest.mark.parametrize("condition,event,expected", [
    ("a and b", {"A": "1", "B": "1"}, True),
    ("a and b", {"A": "1"}, False),
    ("a or b", {"B": "1"}, True),
    ("a and not b", {"A": "1"}, True),
    ("a and not b", {"A": "1", "B": "1"}, False),
    ("not a or b", {"A": "1"}, False),          # not binds tighter than or
    ("a or b and sel_x", {"A": "1"}, True),      # and binds tighter than or
    ("(a or b) and sel_x", {"A": "1"}, False),
    ("1 of sel_*", {"Y": "1"}, True),
    ("1 of sel_*", {"A": "1"}, False),
    ("all of sel_*", {"X": "1"}, False),
    ("all of sel_*", {"X": "1", "Y": "1"}, True),
    ("1 of them", {"B": "1"}, True),
    ("all of them", {"A": "1", "B": "1", "X": "1"}, False),
    ("a and (b or 1 of sel_*)", {"A": "1", "Y": "1"}, True),
    ("A AND NOT B", {"A": "1"}, False),          # names are case-sensitive
])
def test_conditions(condition, event, expected):
    text = rule(CONDITION_BASE + f"  condition: {condition}\n")
    if condition == "A AND NOT B":
        with pytest.raises(SigmaError):
            parse_rule(text)
        return
    assert evaluate(parse_rule(text), event)[0] is expected


def test_matched_selections_are_reported_in_full():
    r = parse_rule(rule(CONDITION_BASE + "  condition: a or b\n"))
    fired, matched = evaluate(r, {"A": "1", "B": "1", "X": "1"})
    assert fired and matched == ["a", "b", "sel_x"]


def test_techniques_come_from_tags():
    r = parse_rule(rule("  s:\n    A: '1'\n  condition: s\n",
                        "tags: [attack.execution, attack.t1059.001, attack.T1105, attack.t1105]\n"))
    assert r.techniques == ["T1059.001", "T1105"]


@pytest.mark.parametrize("text,needle", [
    ("", "empty"),
    ("- a\n- b\n", "mapping"),
    ("title: t\n", "detection is required"),
    ("detection:\n  s: {A: 1}\n  condition: s\n", "title is required"),
    ("title: t\ndetection:\n  s: {A: 1}\n", "condition is required"),
    ("title: t\ndetection:\n  condition: s\n", "at least one selection"),
    (rule("  s:\n    A: '1'\n  condition: s and missing\n"), "not a selection"),
    (rule("  s:\n    A: '1'\n  condition: s and\n"), "ends unexpectedly"),
    (rule("  s:\n    A: '1'\n  condition: (s\n"), "missing ')'"),
    (rule("  s:\n    A: '1'\n  condition: s s\n"), "unexpected"),
    (rule("  s:\n    A: '1'\n  condition: 2 of them\n"), "only '1 of'"),
    (rule("  s:\n    A: '1'\n  condition: s | count() > 5\n"), "aggregation"),
    (rule("  s:\n    A: '1'\n  timeframe: 5m\n  condition: s\n"), "timeframe"),
    (rule("  s:\n    A|base64: '1'\n  condition: s\n"), "not supported"),
    (rule("  s:\n    A|nope: '1'\n  condition: s\n"), "unknown modifier"),
    (rule("  s:\n    A|contains|re: '1'\n  condition: s\n"), "cannot be used together"),
    (rule("  s:\n    A|re: '('\n  condition: s\n"), "invalid regular expression"),
    (rule("  s:\n    A|re: '(a)\\1'\n  condition: s\n"), "backreferences"),
    (rule("  s:\n    A|cidr: 'nope'\n  condition: s\n"), "bad network"),
    (rule("  s:\n    A|exists: 'yes'\n  condition: s\n"), "true or false"),
    (rule("  s:\n    A: {b: 1}\n  condition: s\n"), "nested"),
    (rule("  bad-name:\n    A: '1'\n  condition: s\n"), "bad selection name"),
    (rule("  s:\n    A: '1'\n  condition: s\n", "level: urgent\n"), "level must be"),
    (rule("  s:\n    A: '1'\n  condition: s\n", "status: done\n"), "status must be"),
    ("title: a\ndetection: {s: {A: 1}, condition: s}\n---\ntitle: b\ndetection: {s: {A: 1}, condition: s}\n",
     "several documents"),
    ("title: t\ncorrelation: {type: event_count}\ndetection: {s: {A: 1}, condition: s}\n", "same file"),
    ("title: [unclosed\n", "not valid YAML"),
])
def test_bad_rules_are_rejected_with_a_reason(text, needle):
    with pytest.raises(SigmaError) as exc:
        parse_rule(text)
    assert needle in str(exc.value)


def test_yaml_aliases_are_refused():
    text = "title: t\ndetection:\n  a: &x {F: 1}\n  b: *x\n  condition: a\n"
    with pytest.raises(SigmaError, match="anchors and aliases"):
        parse_rule(text)


def test_yaml_cannot_construct_python_objects():
    with pytest.raises(SigmaError):
        parse_rule("title: !!python/object/apply:os.system ['echo hi']\n"
                   "detection: {s: {A: 1}, condition: s}\n")


def test_oversized_rule_is_refused():
    with pytest.raises(SigmaError, match="too large"):
        parse_rule("title: t\n# " + "x" * 40_000 + "\ndetection: {s: {A: 1}, condition: s}\n")


def test_too_many_values_and_selections_are_refused():
    many = ", ".join(f"'{i}'" for i in range(300))
    with pytest.raises(SigmaError, match="too many values"):
        parse_rule(rule(f"  s:\n    A: [{many}]\n  condition: s\n"))
    sels = "".join(f"  s{i}:\n    A: '1'\n" for i in range(60))
    with pytest.raises(SigmaError, match="too many selections"):
        parse_rule(rule(sels + "  condition: s1\n"))


def test_deeply_nested_condition_is_refused():
    cond = "(" * 30 + "s" + ")" * 30
    with pytest.raises(SigmaError, match="nested too deeply"):
        parse_rule(rule(f"  s:\n    A: '1'\n  condition: {cond}\n"))


def test_catastrophic_regex_is_cut_off_not_hung():
    r = parse_rule(rule("  s:\n    F|re: '(a+)+$'\n  condition: s\n"))
    started = time.monotonic()
    with pytest.raises(SigmaError, match="took too long"):
        evaluate(r, {"F": "a" * 5000 + "!"})
    assert time.monotonic() - started < 2


def test_long_event_values_are_capped_before_matching():
    r = parse_rule(rule("  s:\n    F|endswith: 'tail'\n  condition: s\n"))
    assert not evaluate(r, {"F": "x" * 20_000 + "tail"})[0]


def test_non_dict_event_does_not_fire():
    r = parse_rule(rule("  s:\n    F: '1'\n  condition: s\n"))
    assert evaluate(r, ["F", "1"]) == (False, [])
