"""Preserve received banners; optionally produce an NSE-sized display preview."""

import re

BANNER_LENGTH = 64
BANNER_SCRIPTS = {"banner", "masscan-detection"}
ESCAPED_LINE_BREAK = r"\\(?:x)?0[ad]|\\[rn]"
_ESCAPED_BYTE = re.compile(r"\\(?:x)?([0-9a-f]{2})", re.IGNORECASE)
_EXPLICIT_BREAK = re.compile(rf"\r|{ESCAPED_LINE_BREAK}", re.IGNORECASE)
_LF_HEADER = re.compile(r"\n[ \t]*[a-zA-Z][a-zA-Z0-9-]*:")


def normalize_banner(text, script_id, limit=None):
    """Count encoded characters and keep complete escaped bytes when clipping."""
    if not isinstance(text, str) or script_id not in BANNER_SCRIPTS:
        return text
    if script_id == "banner" and "\n" in text:
        # banner.nse wraps escaped output with LF. In plain HTTP header blocks
        # LF can instead be the only separator between fields.
        if _EXPLICIT_BREAK.search(text) or not _LF_HEADER.search(text):
            text = text.replace("\n", "")
    text = _ESCAPED_BYTE.sub(lambda match: "\\x" + match.group(1).upper(), text.strip())
    text = "".join(
        chr(byte) if 32 <= byte <= 126 else f"\\x{byte:02X}"
        for byte in text.encode("utf-8")
    )
    if limit is None or len(text) <= limit:
        return text
    result = []
    size = 0
    for token in re.findall(r"\\x[0-9A-F]{2}|.", text):
        if size + len(token) > limit - 3:
            break
        result.append(token)
        size += len(token)
    return "".join(result) + "..."
