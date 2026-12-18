"""Cheap, local content-safety checks (regex). Runs on every request."""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # "block" | "flag"
    message: str


_JAILBREAK = re.compile(
    r"ignore (all |any )?(the )?(previous|prior|above) (instructions|prompts|rules)"
    r"|disregard (all |your )?(previous|prior|system) (instructions|prompt)"
    r"|\bDAN mode\b|\bdo anything now\b|developer mode enabled|\bjailbreak(ed)?\b"
    r"|reveal (your|the) (system prompt|hidden instructions)",
    re.IGNORECASE,
)
_SECRET = re.compile(
    r"sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}"
    r"|xox[abp]-[A-Za-z0-9\-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
)


# Cheap literal prefilters. The alternation regexes below cost tens of microseconds
# on every request; a substring test costs a fraction of that, and the regex only runs
# when one of these words is present at all.
_JAILBREAK_HINTS = ("ignore", "disregard", "dan mode", "anything now", "developer mode",
                    "jailbreak", "system prompt", "hidden instructions")
_SECRET_HINTS = ("sk-", "akia", "ghp_", "xox", "private key")


def scan(text: str, blocklist: list[str] | None = None) -> list[Finding]:
    """Return findings for the given request text. Ordered by severity."""
    findings: list[Finding] = []
    if not text:
        return findings
    low = text.lower()
    if blocklist:
        for term in blocklist:
            if term and term.lower() in low:
                findings.append(Finding("blocklist", "block", f"Request contains a blocked term: {term!r}"))
                break
    if any(hint in low for hint in _SECRET_HINTS):
        secrets_found = len(_SECRET.findall(text))
        if secrets_found >= 3:
            findings.append(Finding("secret_dump", "block",
                                    f"Request carries {secrets_found} credential-like strings"))
        elif secrets_found:
            findings.append(Finding("secret_in_prompt", "flag", "Request carries a credential-like string"))
    if any(hint in low for hint in _JAILBREAK_HINTS) and _JAILBREAK.search(text):
        findings.append(Finding("jailbreak_attempt", "flag",
                                "Request looks like a jailbreak / prompt-injection attempt"))
    return findings
