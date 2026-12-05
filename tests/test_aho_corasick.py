"""Unit & obfuscation-resistance tests for the Aho-Corasick policy scanner."""

from voice_audit.aho_corasick import AhoCorasickAutomaton, PatternRule, normalize_for_scan


def test_word_boundary_prevents_substring_false_positives() -> None:
    automaton = AhoCorasickAutomaton([
        PatternRule("R-STOP", "OPT", "stop", "HIGH", word_boundary=True),
        PatternRule("R-IDIOT", "ABUSE", "idiot", "HIGH", word_boundary=True),
    ])
    # "stoppage" and "idiotic" must not trigger word-boundary rules
    assert automaton.scan("There is no stoppage in your service.") == []
    assert automaton.scan("That was an idiotic mistake.") == []

    # Exact word matches must trigger
    matches = automaton.scan("Please stop calling me right now.")
    assert len(matches) == 1
    assert matches[0].rule.rule_id == "R-STOP"


def test_unicode_nfkc_homoglyph_and_zero_width_evasion_defense() -> None:
    automaton = AhoCorasickAutomaton([
        PatternRule("R-THREAT", "COERCION", "send police", "CRITICAL"),
        PatternRule("R-SHAME", "COERCION", "shame your family", "CRITICAL"),
    ])
    obfuscated = "We will s\u200bend p\u043elice and sh\u0430me\ufeff your f\u0430mily!"
    matches = automaton.scan(obfuscated)
    rule_ids = {m.rule.rule_id for m in matches}
    assert rule_ids == {"R-THREAT", "R-SHAME"}


def test_overlapping_and_multi_pattern_single_pass() -> None:
    automaton = AhoCorasickAutomaton([
        PatternRule("R1", "MISREP", "guaranteed", "HIGH"),
        PatternRule("R2", "MISREP", "guaranteed returns", "CRITICAL"),
        PatternRule("R3", "MISREP", "returns", "LOW"),
    ])
    matches = automaton.scan("This product gives guaranteed returns every year.")
    assert {m.rule.rule_id for m in matches} == {"R1", "R2", "R3"}


def test_normalize_for_scan_collapses_whitespace_and_fullwidth() -> None:
    assert normalize_for_scan("  Ｈｅｌｌｏ\u200b   Ｗｏｒｌｄ  ") == "hello world"
