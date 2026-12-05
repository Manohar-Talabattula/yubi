"""O(N + M) Aho-Corasick multi-pattern automaton with Unicode obfuscation defense.

Designed for sub-millisecond pre-TTS scanning of hundreds of policy phrases,
coercion markers, jailbreak signatures, and opt-out intents in a single pass.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import unicodedata

# Common Cyrillic / Greek homoglyphs mapped to ASCII equivalents to defeat
# adversarial text-obfuscation attacks.
_HOMOGLYPH_TABLE = str.maketrans({
    "\u0430": "a",  # Cyrillic а
    "\u0435": "e",  # Cyrillic е
    "\u043e": "o",  # Cyrillic о
    "\u0440": "p",  # Cyrillic р
    "\u0441": "c",  # Cyrillic с
    "\u0443": "y",  # Cyrillic у
    "\u0445": "x",  # Cyrillic х
    "\u0456": "i",  # Cyrillic і
    "\u0455": "s",  # Cyrillic ѕ
    "\u0458": "j",  # Cyrillic ј
    "\u03b1": "a",  # Greek α
    "\u03b5": "e",  # Greek ε
    "\u03bf": "o",  # Greek ο
    "\u03c1": "p",  # Greek ρ
})

_ZERO_WIDTH_CHARS = frozenset({
    "\u200b", "\u200c", "\u200d", "\u200e", "\u200f",
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2060", "\u2061", "\u2062", "\u2063", "\u2064",
    "\ufeff", "\u00ad",
})


def normalize_for_scan(text: str) -> str:
    """Apply NFKC normalization, zero-width stripping, homoglyph folding, and lowercasing."""
    if not text:
        return ""
    nfkc = unicodedata.normalize("NFKC", text)
    if any(ch in _ZERO_WIDTH_CHARS for ch in nfkc):
        nfkc = "".join(ch for ch in nfkc if ch not in _ZERO_WIDTH_CHARS)
    folded = nfkc.lower().translate(_HOMOGLYPH_TABLE)
    return " ".join(folded.split())


@dataclass(slots=True, frozen=True)
class PatternRule:
    """Metadata attached to a compiled phrase inside the Aho-Corasick trie."""

    rule_id: str
    category: str
    pattern: str
    severity: str
    word_boundary: bool = True


@dataclass(slots=True, frozen=True)
class PatternMatch:
    """Single matched rule span in normalized text."""

    rule: PatternRule
    start: int
    end: int


class _TrieNode:
    __slots__ = ("children", "fail", "outputs")

    def __init__(self) -> None:
        self.children: dict[str, _TrieNode] = {}
        self.fail: _TrieNode | None = None
        self.outputs: list[PatternRule] = []


class AhoCorasickAutomaton:
    """Compiled Aho-Corasick automaton supporting single-pass multi-pattern scanning."""

    def __init__(self, rules: list[PatternRule]) -> None:
        self._root = _TrieNode()
        self._compiled = False
        for rule in rules:
            self._insert(rule)
        self._build_failure_links()

    def _insert(self, rule: PatternRule) -> None:
        normalized_pat = normalize_for_scan(rule.pattern)
        if not normalized_pat:
            return
        stored_rule = PatternRule(
            rule_id=rule.rule_id,
            category=rule.category,
            pattern=normalized_pat,
            severity=rule.severity,
            word_boundary=rule.word_boundary,
        )
        node = self._root
        for ch in normalized_pat:
            nxt = node.children.get(ch)
            if nxt is None:
                nxt = _TrieNode()
                node.children[ch] = nxt
            node = nxt
        node.outputs.append(stored_rule)

    def _build_failure_links(self) -> None:
        queue: deque[_TrieNode] = deque()
        for child in self._root.children.values():
            child.fail = self._root
            queue.append(child)

        while queue:
            current = queue.popleft()
            for ch, child in current.children.items():
                fail_state = current.fail
                while fail_state is not None and ch not in fail_state.children:
                    fail_state = fail_state.fail
                child.fail = fail_state.children[ch] if fail_state is not None else self._root
                if child.fail.outputs:
                    child.outputs.extend(child.fail.outputs)
                queue.append(child)
        self._compiled = True

    def scan(self, text: str, already_normalized: bool = False) -> list[PatternMatch]:
        """Scan ``text`` in O(len(text) + len(matches)) and return all matching rules."""
        haystack = text if already_normalized else normalize_for_scan(text)
        if not haystack:
            return []

        matches: list[PatternMatch] = []
        node = self._root
        n = len(haystack)

        for idx, ch in enumerate(haystack):
            while node is not self._root and ch not in node.children:
                assert node.fail is not None
                node = node.fail
            node = node.children.get(ch, self._root)

            if node.outputs:
                for rule in node.outputs:
                    start = idx - len(rule.pattern) + 1
                    end = idx + 1
                    if rule.word_boundary:
                        if start > 0 and haystack[start - 1].isalnum():
                            continue
                        if end < n and haystack[end].isalnum():
                            continue
                    matches.append(PatternMatch(rule=rule, start=start, end=end))
        return matches
