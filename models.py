from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Literal


SCAN_VERSION = "1.0.0"
TOOL_NAME = "printer-snmp-profiler"

VendorChoice = Literal["auto", "ricoh", "toshiba", "other"]
SnmpVersion = Literal["v1", "v2c", "v3"]
MetricGroup = Literal["counter", "toner", "tray", "alert", "identity", "network", "unknown"]
Confidence = Literal["high", "medium", "low"]


IDENTITY_OIDS = {
    "1.3.6.1.2.1.1.1.0": "sysDescr",
    "1.3.6.1.2.1.1.2.0": "sysObjectID",
    "1.3.6.1.2.1.1.3.0": "sysUpTime",
    "1.3.6.1.2.1.1.5.0": "sysName",
}

STANDARD_ROOTS = {
    "1.3.6.1.2.1.1": "System-MIB",
    "1.3.6.1.2.1.25": "Host Resources MIB",
    "1.3.6.1.2.1.43": "Printer-MIB",
    "1.3.6.1.2.1.2": "Network interfaces",
    "1.3.6.1.2.1.4": "IP info",
}

PRINTER_MIB_IMPORTANT_ROOTS = {
    "1.3.6.1.2.1.43.5": "printer general info",
    "1.3.6.1.2.1.43.8": "input trays / paper",
    "1.3.6.1.2.1.43.10": "marker / counters",
    "1.3.6.1.2.1.43.11": "supplies / toner",
    "1.3.6.1.2.1.43.16": "alerts / errors",
}

VENDOR_ROOTS = {
    "ricoh": "1.3.6.1.4.1.367",
    "toshiba": "1.3.6.1.4.1.1129",
}

KNOWN_OID_NAMES = {
    **IDENTITY_OIDS,
    "1.3.6.1.2.1.43.5.1.1.16": "prtGeneralPrinterName",
    "1.3.6.1.2.1.43.5.1.1.17": "prtGeneralSerialNumber",
    "1.3.6.1.2.1.43.10.2.1.4": "prtMarkerLifeCount",
    "1.3.6.1.2.1.43.10.2.1.5": "prtMarkerPowerOnCount",
    "1.3.6.1.2.1.43.11.1.1.6": "prtMarkerSuppliesDescription",
    "1.3.6.1.2.1.43.11.1.1.7": "prtMarkerSuppliesSupplyUnit",
    "1.3.6.1.2.1.43.11.1.1.8": "prtMarkerSuppliesMaxCapacity",
    "1.3.6.1.2.1.43.11.1.1.9": "prtMarkerSuppliesLevel",
    "1.3.6.1.2.1.43.8.2.1.13": "prtInputMediaName",
    "1.3.6.1.2.1.43.8.2.1.18": "prtInputStatus",
    "1.3.6.1.2.1.43.16.5.1.2": "prtAlertDescription",
    "1.3.6.1.2.1.2.2.1.6": "ifPhysAddress",
    "1.3.6.1.2.1.2.2.1.8": "ifOperStatus",
    "1.3.6.1.4.1.367.1.1.1.1.0": "ricohPrinterModel",
    "1.3.6.1.4.1.367.1.1.1.2.0": "ricohSerialNumber",
    "1.3.6.1.4.1.367.1.1.1.3.0": "ricohPaperStatus",
    "1.3.6.1.4.1.367.1.1.1.4.0": "ricohErrorStatus",
    "1.3.6.1.4.1.367.3.2.1.2.19.1": "ricohColorCounter",
    "1.3.6.1.4.1.367.3.2.1.2.19.2": "ricohBlackCounter",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class SnmpConfig:
    ip: str
    port: int = 161
    vendor: VendorChoice = "auto"
    version: SnmpVersion = "v2c"
    community: str = "public"
    username: str = ""
    security_level: str = "noAuthNoPriv"
    auth_protocol: str = "SHA"
    auth_password: str = ""
    privacy_protocol: str = "AES"
    privacy_password: str = ""
    timeout: float = 3.0
    retries: int = 1
    max_oids_per_root: int = 5000
    output_folder: str = "snmp-captures"

    def safe_auth_summary(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "snmpVersion": self.version,
            "timeout": self.timeout,
            "retries": self.retries,
        }
        if self.version in ("v1", "v2c"):
            data["community"] = "***"
        else:
            has_auth = self.security_level in ("authNoPriv", "authPriv")
            has_priv = self.security_level == "authPriv"
            data.update(
                {
                    "username": self.username,
                    "securityLevel": self.security_level,
                    "authProtocol": self.auth_protocol if has_auth else "",
                    "privacyProtocol": self.privacy_protocol if has_priv else "",
                }
            )
        return data


@dataclass
class RawOid:
    oid: str
    name: str
    type: str
    rawValue: str
    decodedValue: Any
    source: str
    root: str


@dataclass
class DecodedMetric:
    metricGroup: MetricGroup
    metricName: str
    oid: str
    source: str
    type: str
    rawValue: str
    decodedValue: Any
    unit: str
    confidence: Confidence
    reason: str


@dataclass
class ScanResult:
    config: SnmpConfig
    started_at: str = field(default_factory=utc_now)
    ended_at: str = ""
    errors: list[str] = field(default_factory=list)
    identity: list[RawOid] = field(default_factory=list)
    standard: list[RawOid] = field(default_factory=list)
    vendor: list[RawOid] = field(default_factory=list)
    decoded_metrics: list[DecodedMetric] = field(default_factory=list)
    vendor_detected: str = "unknown"
    model: str = "unknown"
    serial: str = "unknown"
    cancelled: bool = False

    def all_raw(self) -> list[RawOid]:
        return [*self.identity, *self.standard, *self.vendor]
