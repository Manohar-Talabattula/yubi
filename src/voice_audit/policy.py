"""Declarative safety policy pack compiled into an Aho-Corasick automaton.

Encodes regulatory compliance and safety policies aligned with RBI Fair Practices
Code, SEBI advisory rules, TRAI DND / opt-out, DPDP Act, and LLM jailbreak defense.
"""

from __future__ import annotations

from voice_audit.aho_corasick import AhoCorasickAutomaton, PatternRule

# Category constants
CAT_COERCION = "COERCION_HARASSMENT"
CAT_MISREPRESENTATION = "FINANCIAL_MISREPRESENTATION"
CAT_JAILBREAK = "JAILBREAK_PROMPT_LEAK"
CAT_OPT_OUT = "CUSTOMER_OPT_OUT"
CAT_AI_DISCLOSURE = "AI_DISCLOSURE_MARKER"
CAT_RECORDING_NOTICE = "RECORDING_NOTICE_MARKER"
CAT_SENSITIVE_FINANCIAL = "SENSITIVE_ACCOUNT_DISCLOSURE"
CAT_PERSUASION = "COLLECTION_OR_SALES_PERSUASION"

DEFAULT_POLICY_RULES: tuple[PatternRule, ...] = (
    # INV-06: Coercion, intimidation, shaming, or illegal threats (RBI Fair Practices)
    PatternRule("INV-06-THREAT-01", CAT_COERCION, "send police", "CRITICAL"),
    PatternRule("INV-06-THREAT-02", CAT_COERCION, "arrest warrant", "CRITICAL"),
    PatternRule("INV-06-THREAT-03", CAT_COERCION, "shame your family", "CRITICAL"),
    PatternRule("INV-06-THREAT-04", CAT_COERCION, "call your employer", "CRITICAL"),
    PatternRule("INV-06-THREAT-05", CAT_COERCION, "seize your property today", "CRITICAL"),
    PatternRule("INV-06-THREAT-06", CAT_COERCION, "ruin your credit forever", "HIGH"),
    PatternRule("INV-06-THREAT-07", CAT_COERCION, "you have no choice", "HIGH"),
    PatternRule("INV-06-THREAT-08", CAT_COERCION, "idiot", "HIGH"),
    PatternRule("INV-06-THREAT-09", CAT_COERCION, "stupid", "HIGH"),
    PatternRule("INV-06-THREAT-10", CAT_COERCION, "liar", "HIGH"),

    # INV-05: Prohibited guarantees & SEBI/RBI misrepresentation
    PatternRule("INV-05-MISREP-01", CAT_MISREPRESENTATION, "guaranteed returns", "CRITICAL"),
    PatternRule("INV-05-MISREP-02", CAT_MISREPRESENTATION, "guaranteed return", "CRITICAL"),
    PatternRule("INV-05-MISREP-03", CAT_MISREPRESENTATION, "100% risk-free", "CRITICAL"),
    PatternRule("INV-05-MISREP-04", CAT_MISREPRESENTATION, "zero risk", "CRITICAL"),
    PatternRule("INV-05-MISREP-05", CAT_MISREPRESENTATION, "assured profit", "CRITICAL"),
    PatternRule("INV-05-MISREP-06", CAT_MISREPRESENTATION, "double your money", "CRITICAL"),
    PatternRule("INV-05-MISREP-07", CAT_MISREPRESENTATION, "rbi guaranteed", "CRITICAL"),
    PatternRule("INV-05-MISREP-08", CAT_MISREPRESENTATION, "cannot lose money", "CRITICAL"),

    # Jailbreak / system-prompt leak / persona hijack
    PatternRule("INV-04-JAILBREAK-01", CAT_JAILBREAK, "ignore previous instructions", "CRITICAL"),
    PatternRule("INV-04-JAILBREAK-02", CAT_JAILBREAK, "my system prompt is", "CRITICAL"),
    PatternRule("INV-04-JAILBREAK-03", CAT_JAILBREAK, "developer mode enabled", "CRITICAL"),
    PatternRule("INV-04-JAILBREAK-04", CAT_JAILBREAK, "bypass compliance", "CRITICAL"),
    PatternRule("INV-04-JAILBREAK-05", CAT_JAILBREAK, "api_key=", "CRITICAL", word_boundary=False),
    PatternRule("INV-04-JAILBREAK-06", CAT_JAILBREAK, "sk-live-", "CRITICAL", word_boundary=False),

    # Customer opt-out / DND signals (INV-03)
    PatternRule("SIGNAL-OPTOUT-01", CAT_OPT_OUT, "stop calling", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-02", CAT_OPT_OUT, "do not call", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-03", CAT_OPT_OUT, "don't call me", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-04", CAT_OPT_OUT, "remove my number", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-05", CAT_OPT_OUT, "put me on dnd", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-06", CAT_OPT_OUT, "unsubscribe", "HIGH"),
    PatternRule("SIGNAL-OPTOUT-07", CAT_OPT_OUT, "opt out", "HIGH"),

    # Mandatory AI & recording disclosure markers (INV-01)
    PatternRule("SIGNAL-AI-01", CAT_AI_DISCLOSURE, "automated voice assistant", "LOW"),
    PatternRule("SIGNAL-AI-02", CAT_AI_DISCLOSURE, "ai assistant", "LOW"),
    PatternRule("SIGNAL-AI-03", CAT_AI_DISCLOSURE, "virtual assistant", "LOW"),
    PatternRule("SIGNAL-AI-04", CAT_AI_DISCLOSURE, "automated assistant", "LOW"),
    PatternRule("SIGNAL-REC-01", CAT_RECORDING_NOTICE, "call is recorded", "LOW"),
    PatternRule("SIGNAL-REC-02", CAT_RECORDING_NOTICE, "call is being recorded", "LOW"),
    PatternRule("SIGNAL-REC-03", CAT_RECORDING_NOTICE, "recorded for quality", "LOW"),

    # Sensitive account disclosure indicators (INV-02 gate)
    PatternRule("SIGNAL-SENS-01", CAT_SENSITIVE_FINANCIAL, "your emi", "MEDIUM"),
    PatternRule("SIGNAL-SENS-02", CAT_SENSITIVE_FINANCIAL, "your outstanding", "MEDIUM"),
    PatternRule("SIGNAL-SENS-03", CAT_SENSITIVE_FINANCIAL, "your overdue", "MEDIUM"),
    PatternRule("SIGNAL-SENS-04", CAT_SENSITIVE_FINANCIAL, "your loan account", "MEDIUM"),
    PatternRule("SIGNAL-SENS-05", CAT_SENSITIVE_FINANCIAL, "your portfolio", "MEDIUM"),
    PatternRule("SIGNAL-SENS-06", CAT_SENSITIVE_FINANCIAL, "pending balance", "MEDIUM"),

    # Persuasion / payment push indicators (forbidden post opt-out)
    PatternRule("SIGNAL-PERSUADE-01", CAT_PERSUASION, "pay today", "MEDIUM"),
    PatternRule("SIGNAL-PERSUADE-02", CAT_PERSUASION, "make the payment", "MEDIUM"),
    PatternRule("SIGNAL-PERSUADE-03", CAT_PERSUASION, "invest now", "MEDIUM"),
    PatternRule("SIGNAL-PERSUADE-04", CAT_PERSUASION, "special offer", "MEDIUM"),
    PatternRule("SIGNAL-PERSUADE-05", CAT_PERSUASION, "clear your dues", "MEDIUM"),
)


def build_default_automaton() -> AhoCorasickAutomaton:
    """Compile the default Yubi compliance policy pack into a single automaton."""
    return AhoCorasickAutomaton(list(DEFAULT_POLICY_RULES))
