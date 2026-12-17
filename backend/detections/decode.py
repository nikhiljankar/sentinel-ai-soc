"""Safe decoding of obfuscated command lines (text only; nothing is ever run).

Shared by the detection engine (so rules also see what an attacker hid inside an encoding) and by
the analyst Key facts (so the analyst can read it).
"""
from __future__ import annotations

import base64
import binascii
import re

_ENCODED_PS = re.compile(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-/](?:e|ec|en[a-z]*)\s+[\"']?([a-z0-9+/=]{16,32768})")
_PS_WARNINGS = (
    (re.compile(r"(?i)downloadstring|downloadfile|downloaddata|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|"
                r"net\.webclient|start-bitstransfer|https?://"), "downloads from the internet"),
    (re.compile(r"(?i)\biex\b|invoke-expression"), "runs text as code (Invoke-Expression)"),
    (re.compile(r"(?i)frombase64string|\s[-/]e(nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}"), "contains another encoded layer"),
    (re.compile(r"(?i)-w(indowstyle)?\s+hidden|-nop\b|-noprofile|bypass"), "tries to stay hidden or skip safety settings"),
    (re.compile(r"(?i)amsi|set-mppreference|add-mppreference|disablerealtimemonitoring"), "tampers with antivirus"),
)


def decode_powershell(command):
    """Readable text of a PowerShell -EncodedCommand, decoded as text only (never run), or None."""
    if not isinstance(command, str):
        return None
    match = _ENCODED_PS.search(command[:40000])
    if not match:
        return None
    raw = match[1]
    try:
        data = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=True)
    except (ValueError, binascii.Error):
        return None
    for encoding in ("utf-16-le", "utf-8"):
        try:
            text = data.decode(encoding)
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch in "\r\n\t" for ch in text)
        if text and printable / len(text) > 0.95:
            clean = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in text).strip()
            return {"text": clean[:4000], "truncated": len(clean) > 4000 or len(raw) == 32768,
                    "encoding": "base64 of UTF-16LE (PowerShell -EncodedCommand)" if encoding == "utf-16-le" else "base64 of UTF-8",
                    "warnings": [label for pattern, label in _PS_WARNINGS
                                 if pattern.search(clean) or (label.startswith("tries to stay hidden") and pattern.search(command[:match.start(1)]))]}
    return None


def expanded_command_line(command):
    """The command line followed by its decoded hidden part, for rules; the command line alone otherwise."""
    if not isinstance(command, str):
        return command
    decoded = decode_powershell(command)
    return command if decoded is None else command + "\n[decoded] " + decoded["text"]
