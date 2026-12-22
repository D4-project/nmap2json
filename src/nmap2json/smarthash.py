"""
This module will try to clean headers in reports
The goal is to generate a stable hash between two identical scan.

It blank some value of headers ( for example php session id cookie)
Before hashing the data with sha256

It processes HTTP header scripts, request IDs and protocol clocks in banners.

It does not process some sections in the hash.
["starttime", "endtime", "hsh256"])

TODO:
This code should be heavily re-factored in ordre to have flexible configuration
in a yaml or json configuration file and massive speedup.
All regex should be pre-compiled at start for performances.
All Headers sould be processed once.
"""

import json
import hashlib
import os
import re
from copy import deepcopy
from importlib import resources

from .banner import ESCAPED_LINE_BREAK

HASH_EXCLUSIONS_ENV = "NMAP2JSON_HASH_EXCLUSIONS"
HASH_EXCLUSIONS_RESOURCE = "hash_exclusions.json"

SMART_HASH_SCRIPTS = ["http-headers", "http-security-headers"]


def _read_hash_exclusions_config():
    config_path = os.environ.get(HASH_EXCLUSIONS_ENV)
    if config_path:
        with open(config_path, "r", encoding="utf-8") as config_file:
            return json.load(config_file)

    config_resource = resources.files(__package__).joinpath(HASH_EXCLUSIONS_RESOURCE)
    return json.loads(config_resource.read_text(encoding="utf-8"))


def _load_hash_exclusion_headers():
    config = _read_hash_exclusions_config()
    headers = config.get("http_headers_to_mask")
    if not isinstance(headers, list) or not all(isinstance(h, str) for h in headers):
        raise ValueError("hash exclusion config requires http_headers_to_mask strings")
    return headers


# Headers where cleanup may occurs.
HEADERS_TOCLEAN = _load_hash_exclusion_headers()

# Explicit textual protocol dates only: never guess that numbers are epochs.
_DAY = r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
_MONTH = r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)"
_DATE = (
    rf"{_DAY},[ \t]+(?:\d{{1,2}}[- ]{_MONTH}[- ]\d{{4}}"
    rf"|{_MONTH}[ \t]+\d{{1,2}}[ \t]+\d{{4}})"
    r"[ \t]+\d{2}:\d{2}:\d{2}[ \t]+(?:[+-]\d{4}|[A-Z]{2,4})"
)
_DATE_RE = re.compile(rf"\b{_DATE}(?![\w+-])", re.IGNORECASE)
# Nmap banner output can contain literal \\x0d\\x0a or \\0d\\0a.
_LINE_BREAK = rf"[\r\n]|{ESCAPED_LINE_BREAK}"
_LINE_START = rf"(?:^|{_LINE_BREAK})"
# Banners can contain non-HTTP data. Only mask these configured request IDs.
_BANNER_ID_PATTERNS = [
    re.compile(
        rf"({_LINE_START}[ \t]*{re.escape(header)}[ \t]*:[ \t]*)"
        rf"(.*?)(?={_LINE_BREAK}|\Z)",
        re.IGNORECASE,
    )
    for header in HEADERS_TOCLEAN
    if header.lower() in {"cf-ray", "rndr-id"}
]
_HEADER_DATE_RE = re.compile(
    rf"({_LINE_START}[ \t]*Date:[ \t]*)({_DATE})(?![\w+-])",
    re.IGNORECASE,
)
_SMTP_DATE_RE = re.compile(
    rf"({_LINE_START}220[^\r\n]*?;[ \t]*)({_DATE})(?![\w+-])",
    re.IGNORECASE,
)
_COOKIE_EXPIRY_RE = re.compile(r"(\bexpires=)([^;\r\n]*)", re.IGNORECASE)
_TRUNCATED_DATE_RE = re.compile(
    rf"({_LINE_START}[ \t]*Date:[ \t]*)(?:(?!\\(?:x)?0[ad]|[\r\n]).)*\.\.\.$",
    re.IGNORECASE,
)
_FTP_CLOCK_RE = re.compile(
    r"(220[- ]Local time is now )\d{1,2}(?::\d{0,2}){0,2}", re.IGNORECASE
)


def volatile_dates(text: str):
    """Mask protocol clock values, not certificate or Last-Modified dates."""
    for pattern in (_HEADER_DATE_RE, _SMTP_DATE_RE):
        text = pattern.sub(lambda match: match.group(1) + "[DATE]", text)
    text = _TRUNCATED_DATE_RE.sub(lambda match: match.group(1) + "[DATE]...", text)
    text = _FTP_CLOCK_RE.sub(lambda match: match.group(1) + "[TIME]", text)
    return text


def filter_keys(obj: dict | list, exclude_keys: list):
    """
    Recursively filter out specified keys from dictionaries and lists
    Used before hashing.
    """
    if isinstance(obj, dict):
        return {
            k: filter_keys(v, exclude_keys)
            for k, v in obj.items()
            if k not in exclude_keys
        }
    elif isinstance(obj, list):
        return [filter_keys(i, exclude_keys) for i in obj]
    else:
        return obj


def headers_smart_hash(obj: dict, exclude_keys=None):
    """
    Generate sha256 of normalised result result.
    """
    exclude_keys = exclude_keys or []
    # Scanner provenance is report metadata, not a content identity component.
    # Restrict this to the host report: NSE fields named engine remain meaningful.
    if isinstance(obj, dict) and "addr" in obj and "ports" in obj:
        obj = {key: value for key, value in obj.items() if key != "engine"}
    filtered = filter_keys(obj, exclude_keys)  # Remove some fiels from report
    filtered = master_clean(filtered, SMART_HASH_SCRIPTS)  # Heaving filtering out.
    obj_str = json.dumps(
        filtered,
    )  # dump result before hashing.
    return hashlib.sha256(obj_str.encode("utf-8")).hexdigest()


def port_smart_hash(port: dict, exclude_keys=None):
    """
    Generate sha256 of normalised port result.
    """
    exclude_keys = exclude_keys or ["hsh256"]
    filtered = filter_keys({"ports": [port]}, exclude_keys)
    filtered = master_clean(filtered, SMART_HASH_SCRIPTS)
    obj_str = json.dumps(filtered["ports"][0])
    return hashlib.sha256(obj_str.encode("utf-8")).hexdigest()


def script_smart_hash(script: dict, exclude_keys=None):
    """
    Generate sha256 of normalised NSE script result.
    """
    exclude_keys = exclude_keys or ["hsh256"]
    filtered = filter_keys({"ports": [{"scripts": [script]}]}, exclude_keys)
    filtered = master_clean(filtered, SMART_HASH_SCRIPTS)
    obj_str = json.dumps(filtered["ports"][0]["scripts"][0])
    return hashlib.sha256(obj_str.encode("utf-8")).hexdigest()


###############################################
# Masking


def mask_same_length(match):
    """
    This replace by X with the good size.
    """
    return "".join("X" if c != " " else " " for c in match.group(0))


def mask_value(match):
    """
    This replace the snd match group with X
    """
    value = match.group(2)
    masked = "X" * len(value)
    return f"{match.group(1)}{masked}"


def mask_cookie_value(match):
    """
    This replace the cookies values.
    """
    key = match.group(1)
    # value = match.group(2)  ; Lenght of the substitutions.
    suffix = match.group(3) or ""
    masked = "[REDACTED]"  # or X = value
    return f"{key}={masked}{suffix}"


###############################################
# Generic deletions


def no_time(nt_input: str):
    """
    Remove "time" from a string
    """
    return _DATE_RE.sub("[DATE]", nt_input)


def no_uid(nu_input: str):
    """
    Remove Any UID references, for example
    04a843ac-a0e7-4b62-8abb-6495dbb70833
    """
    pattern = r"(?:[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12})"
    return re.sub(pattern, mask_same_length, nu_input)


###############################################$
# Custom deletions.


def anonymise_nonce(an_input: str):
    """
    replace nonce in some headers.
    """
    pattern = re.compile(r'nonce[-=]"?([a-zA-Z0-9_\-\+]+)')
    return pattern.sub(mask_same_length, an_input)


def anonymise_correlation_id(an_corr: str):
    """
    replace corelation id only in some headers.
    X-Gitlab-Meta: {"correlation_id":"01K6GEFC3J1D6KJT17DG7QGDA3","version":"1"}
    """
    pattern = re.compile(r'(correlation_id"[:]"([a-zA-Z0-9_\-\+]+))')
    return pattern.sub(mask_same_length, an_corr)


def anonymise_cookies(ac_input):
    """This function anonymise cookies value.
    # We do not replace exact size, since session cookies size varies.
    # And this could kill de unique hashing.
    """

    # Replace betwwen = and ; or endline
    pattern = re.compile(r"(Set-Cookie:\s*[^=]+)=([^;]+)(;[^\n]*|$)", re.IGNORECASE)
    return pattern.sub(mask_cookie_value, ac_input)


def anonymise_headers(input_text: str, headers: list):
    """
    This function will anonymise headers
    and also some pamareters in headers.
    Need to be refactored ... too many scans.
    """
    for header in headers:
        # Cherche le header même si la ligne est indentée
        if re.search(
            rf"^\s*{re.escape(header)}\s*:", input_text, re.IGNORECASE | re.MULTILINE
        ):
            if header.lower().startswith(
                "content-security-policy"
            ) or header.lower().startswith("www-authenticate"):
                # Anonymise les nonce dans tout le texte (CSP complet)
                input_text = anonymise_nonce(input_text)
                continue
            elif header.lower().startswith("x-gitlab-meta"):
                input_text = anonymise_correlation_id(input_text)
                continue
        # Masque la valeur des autres headers
        pattern = re.compile(
            rf"(^\s*{re.escape(header)}\s*:\s*)(.+)", re.IGNORECASE | re.MULTILINE
        )
        input_text = pattern.sub(mask_value, input_text)
    return input_text


#######################################
# Main function.


def _exclude_nonzero_response_ttl(state):
    """Omit changing hop limits while preserving the legacy zero value."""
    if isinstance(state, dict) and state.get("reason_ttl") not in (None, 0, "0"):
        del state["reason_ttl"]


def master_clean(not_dedup_nmap_result: dict, scripts: list):
    """
    This function will try to remove non relevant data inside a
    for example, etags, timestamp, cookies value...
    in order to be able to generate a smart hash that is not moving between two scans.

    """
    result = deepcopy(not_dedup_nmap_result)

    _exclude_nonzero_response_ttl(result.get("status"))
    for port in result.get("ports", []):
        _exclude_nonzero_response_ttl(port.get("state"))
        if port.get("scripts"):
            for item in port.get("scripts"):
                to_clean = item.get("output")
                if not isinstance(to_clean, str):
                    continue
                if item.get("id") in scripts:
                    cleaned = anonymise_headers(
                        anonymise_cookies(no_uid(volatile_dates(to_clean))),
                        HEADERS_TOCLEAN,
                    )
                    # Cookie expiry clocks also move between scans.
                    cleaned = _COOKIE_EXPIRY_RE.sub(
                        lambda match: match.group(1) + no_time(match.group(2)),
                        cleaned,
                    )
                    item["output"] = cleaned
                elif item.get("id") in ("banner", "masscan-detection"):
                    cleaned = volatile_dates(to_clean)
                    for pattern in _BANNER_ID_PATTERNS:
                        cleaned = pattern.sub(mask_value, cleaned)
                    item["output"] = cleaned
    return result
