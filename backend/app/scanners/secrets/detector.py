"""Passive secret pattern detector.

`scan_text()` returns SecretMatch objects that contain ONLY redacted evidence and a keyed
fingerprint. The raw matched value never leaves this function and is never logged, stored,
sent anywhere, or used to authenticate.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field

from app.core.crypto import fingerprint, redact
from app.scanners.secrets.rules import BUILTIN_RULES, PLACEHOLDER_HINTS

MAX_LINE_CONTEXT = 160


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class CompiledRule:
    rule_id: str
    name: str
    category: str
    regex: re.Pattern
    secret_group: int
    min_entropy: float
    base_confidence: float
    severity: str
    publishable: bool
    remediation: str


@dataclass
class SecretMatch:
    rule_id: str
    name: str
    category: str
    severity: str
    confidence: float
    fingerprint: str
    redacted: str
    line_number: int | None
    redacted_context: str
    entropy: float
    length: int
    publishable: bool
    remediation: str
    reasons: list[str] = field(default_factory=list)

    @property
    def confidence_label(self) -> str:
        return "High" if self.confidence >= 0.75 else "Medium" if self.confidence >= 0.5 else "Low"


def compile_rules(rules: list[dict] | None = None) -> list[CompiledRule]:
    out = []
    for r in rules if rules is not None else BUILTIN_RULES:
        if r.get("enabled", True) is False:
            continue
        try:
            rx = re.compile(r["pattern"])
        except re.error:
            continue
        out.append(CompiledRule(
            rule_id=r["rule_id"], name=r["name"], category=r["category"], regex=rx,
            secret_group=r.get("secret_group", 0), min_entropy=r.get("min_entropy", 0.0),
            base_confidence=r.get("base_confidence", 0.6), severity=str(r.get("severity", "medium")),
            publishable=r.get("publishable", False), remediation=r.get("remediation", ""),
        ))
    return out


def _secret_from_match(m: re.Match, group: int) -> str | None:
    if group == -1:  # first non-empty group
        return next((g for g in m.groups() if g), None) or m.group(0)
    try:
        return m.group(group)
    except IndexError:
        return m.group(0)


def _looks_placeholder(value: str, context: str) -> bool:
    low = value.lower()
    if any(h in low for h in PLACEHOLDER_HINTS):
        return True
    if len(set(value)) <= 3:  # aaaaaaa, 000000
        return True
    return False


_TOKENISH = re.compile(r"[A-Za-z0-9_\-+/=.]{20,}")


def mask_high_entropy(ctx: str) -> str:
    """Defense in depth: mask any long random-looking token left in a context snippet."""
    def sub(m: re.Match) -> str:
        tok = m.group(0)
        if shannon_entropy(tok) >= 3.5 and not tok.startswith(("http", "www.")) and "*" not in tok:
            return redact(tok)
        return tok
    return _TOKENISH.sub(sub, ctx)


def scan_text(text: str, source_url: str, rules: list[CompiledRule] | None = None, max_findings: int = 200) -> list[SecretMatch]:
    rules = rules if rules is not None else compile_rules()
    line_starts = [0] + [i + 1 for i, c in enumerate(text) if c == "\n"]

    def line_of(pos: int) -> int:
        lo, hi = 0, len(line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    test_file = bool(re.search(r"(?i)(test|mock|fixture|spec)\.", source_url)) or "/test/" in source_url.lower()
    # Pass 1: collect candidate spans (raw values live only inside this function).
    cands: list[tuple[CompiledRule, str, int, int, float]] = []
    for rule in rules:
        for m in rule.regex.finditer(text):
            raw = _secret_from_match(m, rule.secret_group)
            if not raw:
                continue
            ent = shannon_entropy(raw)
            if rule.min_entropy and ent < rule.min_entropy:
                continue
            if _looks_placeholder(raw, ""):
                continue
            pos = text.find(raw, m.start(), m.end())
            pos = m.start() if pos < 0 else pos
            cands.append((rule, raw, pos, pos + len(raw), ent))
            if len(cands) >= max_findings * 3:
                break
    spans = [(a, b) for _, _, a, b, _ in cands]

    # Pass 2: build findings with every candidate value redacted out of each context.
    found: dict[tuple[str, str], SecretMatch] = {}
    for rule, raw, a, b, ent in cands:
        fp = fingerprint(raw, namespace="secret")
        key = (rule.rule_id, fp)
        if key in found:
            continue
        w0, w1 = max(0, a - 60), min(len(text), b + 60)
        pieces, cur = [], w0
        for s0, s1 in sorted(sp for sp in spans if sp[1] > w0 and sp[0] < w1):
            s0, s1 = max(s0, cur), min(s1, w1)
            if s0 < cur:
                continue
            pieces.append(text[cur:s0])
            pieces.append(redact(text[s0:s1]))
            cur = s1
        pieces.append(text[cur:w1])
        ctx = mask_high_entropy("".join(pieces).replace("\n", " "))
        if len(ctx) > MAX_LINE_CONTEXT:
            ctx = ctx[:MAX_LINE_CONTEXT] + "..."
        reasons = []
        conf = rule.base_confidence
        if ent >= 4.5:
            conf += 0.05
            reasons.append("high entropy")
        if test_file:
            conf -= 0.15
            reasons.append("file looks like test code")
        if rule.publishable:
            reasons.append("key type is designed to be public")
        found[key] = SecretMatch(
            rule_id=rule.rule_id, name=rule.name, category=rule.category, severity=rule.severity,
            confidence=round(max(0.05, min(0.99, conf)), 2), fingerprint=fp, redacted=redact(raw),
            line_number=line_of(a), redacted_context=ctx, entropy=round(ent, 2), length=len(raw),
            publishable=rule.publishable, remediation=rule.remediation, reasons=reasons,
        )
        if len(found) >= max_findings:
            break
    del cands, spans  # drop references to plaintext values
    return list(found.values())
