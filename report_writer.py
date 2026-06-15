from __future__ import annotations

import json
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from classifier import find_identity_value, sanitize_path_part
from models import SCAN_VERSION, TOOL_NAME, DecodedMetric, RawOid, ScanResult


def _json_dump(path: Path, data: Any) -> None:
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, default=str) + "\n", encoding="utf-8")


def _metric_dict(metric: DecodedMetric) -> dict[str, Any]:
    return asdict(metric)


def _raw_dict(item: RawOid) -> dict[str, Any]:
    return asdict(item)


def _duration_ms(result: ScanResult) -> int:
    try:
        start = datetime.fromisoformat(result.started_at.replace("Z", "+00:00"))
        end = datetime.fromisoformat(result.ended_at.replace("Z", "+00:00"))
        return int((end - start).total_seconds() * 1000)
    except Exception:
        return 0


def _decoded_by_group(metrics: list[DecodedMetric]) -> dict[str, Any]:
    grouped = {
        "identity": {},
        "counters": [],
        "toners": [],
        "supplies": [],
        "trays": [],
        "alerts": [],
        "network": [],
        "unknownCandidates": [],
    }
    for metric in metrics:
        item = _metric_dict(metric)
        if metric.metricGroup == "identity":
            grouped["identity"][metric.metricName] = item
        elif metric.metricGroup == "counter":
            grouped["counters"].append(item)
        elif metric.metricGroup == "toner":
            grouped["toners"].append(item)
        elif metric.metricGroup == "tray":
            grouped["trays"].append(item)
        elif metric.metricGroup == "alert":
            grouped["alerts"].append(item)
        elif metric.metricGroup == "network":
            grouped["network"].append(item)
        else:
            grouped["unknownCandidates"].append(item)
    return grouped


def _candidate_profile(result: ScanResult) -> dict[str, Any]:
    profile_metrics: dict[str, list[dict[str, Any]]] = {}
    for metric in result.decoded_metrics:
        if metric.metricGroup == "unknown" and metric.confidence == "low":
            group = "unknownCandidates"
        else:
            group = metric.metricGroup
        profile_metrics.setdefault(group, []).append(
            {
                "metricName": metric.metricName,
                "oid": metric.oid,
                "sampleValue": metric.decodedValue,
                "type": metric.type,
                "unit": metric.unit,
                "confidence": metric.confidence,
                "source": metric.source,
                "notes": metric.reason,
            }
        )

    return {
        "vendor": result.vendor_detected,
        "model": result.model,
        "snmpVersionTested": result.config.version,
        "identity": {
            "sysDescr": find_identity_value(result.identity, "sysDescr"),
            "sysObjectId": find_identity_value(result.identity, "sysObjectID"),
            "sysName": find_identity_value(result.identity, "sysName"),
            "sysUpTime": find_identity_value(result.identity, "sysUpTime"),
            "serial": result.serial,
        },
        "metrics": profile_metrics,
        "modelExceptions": {},
    }


def _report(result: ScanResult) -> dict[str, Any]:
    identity = result.identity
    return {
        "tool": TOOL_NAME,
        "scanVersion": SCAN_VERSION,
        "device": {
            "ip": result.config.ip,
            "port": result.config.port,
            "vendorSelected": result.config.vendor,
            "vendorDetected": result.vendor_detected,
            "model": result.model,
            "serial": result.serial,
            "snmpVersion": result.config.version,
            "sysDescr": find_identity_value(identity, "sysDescr"),
            "sysObjectId": find_identity_value(identity, "sysObjectID"),
            "sysName": find_identity_value(identity, "sysName"),
            "sysUpTime": find_identity_value(identity, "sysUpTime"),
            "auth": result.config.safe_auth_summary(),
        },
        "scan": {
            "startedAt": result.started_at,
            "endedAt": result.ended_at,
            "durationMs": _duration_ms(result),
            "oidCount": len(result.all_raw()),
            "identityOidCount": len(result.identity),
            "standardOidCount": len(result.standard),
            "vendorOidCount": len(result.vendor),
            "cancelled": result.cancelled,
            "errors": result.errors,
        },
        "walks": {
            "identity": [_raw_dict(item) for item in result.identity],
            "standard": [_raw_dict(item) for item in result.standard],
            "vendor": [_raw_dict(item) for item in result.vendor],
        },
        "decodedMetrics": _decoded_by_group(result.decoded_metrics),
        "candidateProfile": _candidate_profile(result),
    }


def _summary_text(result: ScanResult, output_dir: Path) -> str:
    return "\n".join(
        [
            "printer-snmp-profiler summary",
            f"Output: {output_dir}",
            f"Device: {result.config.ip}:{result.config.port}",
            f"Vendor selected/detected: {result.config.vendor}/{result.vendor_detected}",
            f"Model: {result.model}",
            f"Serial: {result.serial}",
            f"SNMP version: {result.config.version}",
            f"OID counts: identity={len(result.identity)}, standard={len(result.standard)}, vendor={len(result.vendor)}",
            f"Decoded metrics: {len(result.decoded_metrics)}",
            f"Cancelled: {result.cancelled}",
            "Errors:",
            *[f"- {error}" for error in result.errors],
            "",
            "Use scan-report.json and candidate-profile.json as input for FleetLink vendor profile work.",
        ]
    )


def write_reports(result: ScanResult) -> Path:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    folder_name = "_".join(
        [
            sanitize_path_part(result.vendor_detected),
            sanitize_path_part(result.model),
            sanitize_path_part(result.serial),
            sanitize_path_part(result.config.version),
            timestamp,
        ]
    )
    base = Path(result.config.output_folder).expanduser()
    output_dir = base / folder_name
    output_dir.mkdir(parents=True, exist_ok=True)

    identity = [_raw_dict(item) for item in result.identity]
    standard = [_raw_dict(item) for item in result.standard]
    vendor = [_raw_dict(item) for item in result.vendor]
    decoded = [_metric_dict(metric) for metric in result.decoded_metrics]
    candidate = _candidate_profile(result)

    _json_dump(output_dir / "scan-report.json", _report(result))
    _json_dump(output_dir / "raw-identity.json", identity)
    _json_dump(output_dir / "raw-standard-walk.json", standard)
    _json_dump(output_dir / "raw-vendor-walk.json", vendor)
    _json_dump(output_dir / "decoded-metrics.json", decoded)
    _json_dump(output_dir / "candidate-profile.json", candidate)
    (output_dir / "summary.txt").write_text(_summary_text(result, output_dir) + "\n", encoding="utf-8")
    return output_dir
