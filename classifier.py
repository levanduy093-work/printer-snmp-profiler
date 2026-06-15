from __future__ import annotations

import re
from typing import Iterable

from models import RawOid, VENDOR_ROOTS


def detect_vendor(sys_descr: str, sys_object_id: str, selected: str) -> str:
    if selected != "auto":
        return selected
    text = f"{sys_descr} {sys_object_id}".lower()
    if "ricoh" in text or sys_object_id.startswith(VENDOR_ROOTS["ricoh"] + "."):
        return "ricoh"
    if "toshiba" in text or sys_object_id.startswith(VENDOR_ROOTS["toshiba"] + "."):
        return "toshiba"
    return "unknown"


def enterprise_root_from_sys_object_id(sys_object_id: str) -> str | None:
    prefix = "1.3.6.1.4.1."
    if not sys_object_id.startswith(prefix):
        return None
    remainder = sys_object_id[len(prefix) :].split(".")
    if not remainder or not remainder[0].isdigit():
        return None
    return prefix + remainder[0]


def find_identity_value(raw: Iterable[RawOid], name_or_oid: str) -> str:
    for item in raw:
        if item.name == name_or_oid or item.oid == name_or_oid:
            return str(item.decodedValue)
    return ""


def guess_model(sys_descr: str, sys_name: str) -> str:
    text = sys_descr or sys_name
    if not text:
        return "unknown"
    patterns = [
        r"(MP\s?[A-Z]?\d{3,5}[A-Z]*)",
        r"(IM\s?[A-Z]?\s?\d{3,5})",
        r"(e-STUDIO[\w\s-]{3,32})",
        r"(TOSHIBA[\w\s-]{3,32})",
        r"(RICOH[\w\s-]{3,32})",
    ]
    for pattern in patterns:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            return re.sub(r"\s+", " ", match.group(1)).strip()
    return text[:80].strip() or "unknown"


def sanitize_path_part(value: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9._-]+", "-", value.strip())
    safe = safe.strip("-._")
    return safe[:80] or "unknown"
