from __future__ import annotations

from collections import defaultdict
from typing import Iterable

from models import DecodedMetric, RawOid


SUPPLY_COLOR_WORDS = {
    "black": "blackToner",
    "bk": "blackToner",
    "cyan": "cyanToner",
    "magenta": "magentaToner",
    "yellow": "yellowToner",
    "waste": "wasteToner",
    "drum": "drum",
    "developer": "developer",
    "fuser": "fuser",
    "transfer": "transferBelt",
    "maintenance": "maintenanceKit",
}

ALERT_WORDS = {
    "jam": "paperJam",
    "paper empty": "outOfPaper",
    "out of paper": "outOfPaper",
    "low toner": "lowToner",
    "toner low": "lowToner",
    "no toner": "noToner",
    "door": "doorOpen",
    "offline": "offline",
    "service": "serviceRequired",
    "maintenance": "maintenanceRequired",
    "error": "errorCode",
}


def _metric(
    group: str,
    name: str,
    item: RawOid,
    source: str,
    unit: str,
    confidence: str,
    reason: str,
    value=None,
) -> DecodedMetric:
    return DecodedMetric(
        metricGroup=group,
        metricName=name,
        oid=item.oid,
        source=source,
        type=item.type,
        rawValue=item.rawValue,
        decodedValue=item.decodedValue if value is None else value,
        unit=unit,
        confidence=confidence,
        reason=reason,
    )


def _suffix_index(oid: str, base: str) -> str:
    if oid.startswith(base + "."):
        return oid[len(base) + 1 :]
    return oid.rsplit(".", 1)[-1]


def decode_metrics(raw_items: Iterable[RawOid]) -> list[DecodedMetric]:
    raw = list(raw_items)
    metrics: list[DecodedMetric] = []
    seen: set[tuple[str, str]] = set()

    def add(metric: DecodedMetric) -> None:
        key = (metric.metricName, metric.oid)
        if key not in seen:
            metrics.append(metric)
            seen.add(key)

    for item in raw:
        if item.type in ("NoSuchInstance", "NoSuchObject", "EndOfMibView"):
            continue
        if item.oid == "responseTimeMs":
            add(_metric("network", "responseTimeMs", item, item.source, "milliseconds", "high", "Measured SNMP GET response time."))
        elif item.name == "sysDescr":
            add(_metric("identity", "sysDescr", item, "standard", "text", "high", "Standard System-MIB sysDescr."))
        elif item.name == "sysObjectID":
            add(_metric("identity", "sysObjectId", item, "standard", "oid", "high", "Standard System-MIB sysObjectID."))
        elif item.name == "sysUpTime":
            add(_metric("identity", "uptime", item, "standard", "ticks", "high", "Standard System-MIB sysUpTime."))
        elif item.name == "sysName":
            add(_metric("identity", "sysName", item, "standard", "text", "high", "Standard System-MIB sysName."))
        elif item.name == "prtGeneralSerialNumber":
            add(_metric("identity", "serial", item, "standard", "text", "high", "Printer-MIB serial number."))
        elif item.name == "ifPhysAddress" and item.decodedValue:
            add(_metric("network", "macAddress", item, "standard", "mac", "medium", "Network interface physical address."))
        elif item.name == "ifOperStatus":
            add(_metric("network", "interfaceStatus", item, "standard", "status", "medium", "IF-MIB operational status."))
        elif item.name == "ricohPrinterModel":
            add(_metric("identity", "ricohPrinterModel", item, "vendor", "text", "high", "Ricoh private OID for printer model."))
        elif item.name == "ricohSerialNumber":
            add(_metric("identity", "serial", item, "vendor", "text", "high", "Ricoh private OID for serial number."))
        elif item.name == "ricohPaperStatus":
            add(_metric("tray", "ricohPaperStatus", item, "vendor", "text", "high", "Ricoh private OID for paper status."))
        elif item.name == "ricohErrorStatus":
            add(_metric("alert", "ricohErrorStatus", item, "vendor", "text", "high", "Ricoh private OID for error/warning status."))
        elif item.name == "ricohColorCounter":
            add(_metric("counter", "counterColor", item, "vendor", "pages", "high", "Ricoh private OID for color page counter."))
        elif item.name == "ricohBlackCounter":
            add(_metric("counter", "counterBlack", item, "vendor", "pages", "high", "Ricoh private OID for black/mono page counter."))

    for item in raw:
        if item.type in ("NoSuchInstance", "NoSuchObject", "EndOfMibView"):
            continue
        if item.oid.startswith("1.3.6.1.2.1.43.10.2.1.4."):
            add(_metric("counter", "counterTotal", item, "standard", "pages", "high", "Printer-MIB prtMarkerLifeCount."))
        elif item.oid.startswith("1.3.6.1.2.1.43.10.2.1.5."):
            add(_metric("counter", "counterPowerOn", item, "standard", "pages", "medium", "Printer-MIB prtMarkerPowerOnCount."))

    descriptions: dict[str, str] = {}
    max_capacity: dict[str, int] = {}
    current_level: dict[str, RawOid] = {}
    for item in raw:
        if item.oid.startswith("1.3.6.1.2.1.43.11.1.1.6."):
            descriptions[_suffix_index(item.oid, "1.3.6.1.2.1.43.11.1.1.6")] = str(item.decodedValue).lower()
        elif item.oid.startswith("1.3.6.1.2.1.43.11.1.1.8."):
            try:
                max_capacity[_suffix_index(item.oid, "1.3.6.1.2.1.43.11.1.1.8")] = int(item.decodedValue)
            except Exception:
                pass
        elif item.oid.startswith("1.3.6.1.2.1.43.11.1.1.9."):
            current_level[_suffix_index(item.oid, "1.3.6.1.2.1.43.11.1.1.9")] = item

    for idx, item in current_level.items():
        desc = descriptions.get(idx, "")
        metric_name = "supplyLevel"
        for word, name in SUPPLY_COLOR_WORDS.items():
            if word in desc:
                metric_name = name
                break
        unit = "unknown"
        value = item.decodedValue
        confidence = "medium"
        reason = "Printer-MIB supplies level with description heuristic."
        try:
            numeric = int(item.decodedValue)
            cap = max_capacity.get(idx)
            if cap and cap > 0 and numeric >= 0:
                value = round((numeric / cap) * 100, 2)
                unit = "percent"
                confidence = "high"
                reason = "Printer-MIB supplies level divided by max capacity."
            elif 0 <= numeric <= 100:
                unit = "percent"
                value = numeric
                confidence = "medium"
        except Exception:
            pass
        add(_metric("toner", metric_name, item, "standard", unit, confidence, reason, value=value))

    tray_fields: dict[str, dict[str, RawOid]] = defaultdict(dict)
    for item in raw:
        if item.oid.startswith("1.3.6.1.2.1.43.8.2.1.13."):
            tray_fields[_suffix_index(item.oid, "1.3.6.1.2.1.43.8.2.1.13")]["name"] = item
        elif item.oid.startswith("1.3.6.1.2.1.43.8.2.1.9."):
            tray_fields[_suffix_index(item.oid, "1.3.6.1.2.1.43.8.2.1.9")]["capacity"] = item
        elif item.oid.startswith("1.3.6.1.2.1.43.8.2.1.10."):
            tray_fields[_suffix_index(item.oid, "1.3.6.1.2.1.43.8.2.1.10")]["remaining"] = item
        elif item.oid.startswith("1.3.6.1.2.1.43.8.2.1.18."):
            tray_fields[_suffix_index(item.oid, "1.3.6.1.2.1.43.8.2.1.18")]["status"] = item

    for idx, fields in tray_fields.items():
        for key, item in fields.items():
            unit = "status" if key == "status" else "sheets" if key in ("capacity", "remaining") else "text"
            add(_metric("tray", f"tray{idx}_{key}", item, "standard", unit, "medium", f"Printer-MIB tray {key} field."))

    for item in raw:
        if item.type in ("NoSuchInstance", "NoSuchObject", "EndOfMibView"):
            continue
        if item.oid.startswith("1.3.6.1.2.1.43.16.") or "alert" in item.name.lower():
            text = str(item.decodedValue).lower()
            metric_name = "warningMessage"
            for word, name in ALERT_WORDS.items():
                if word in text:
                    metric_name = name
                    break
            add(_metric("alert", metric_name, item, "standard", "text", "medium", "Printer-MIB alert branch or alert-like text."))

    for item in raw:
        if item.type in ("NoSuchInstance", "NoSuchObject", "EndOfMibView"):
            continue
        lower_name = item.name.lower()
        lower_value = str(item.decodedValue).lower()
        if item.source == "vendor" and any(word in lower_name + " " + lower_value for word in ("serial", "counter", "toner", "drum", "firmware", "jam", "paper", "error")):
            add(_metric("unknown", "vendorCandidate", item, "heuristic", "unknown", "low", "Vendor-private OID matched monitoring keywords; requires field confirmation."))

    return metrics
