from __future__ import annotations

import threading
import time
from typing import Callable

from classifier import detect_vendor, enterprise_root_from_sys_object_id, find_identity_value, guess_model
from decoder import decode_metrics
from models import IDENTITY_OIDS, STANDARD_ROOTS, VENDOR_ROOTS, ScanResult, SnmpConfig, utc_now
from report_writer import write_reports
from snmp_client import SnmpClient, SnmpError


LogFn = Callable[[str], None]
ProgressFn = Callable[[str, int, int], None]


class ScanController:
    def __init__(self):
        self._cancel = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def reset(self) -> None:
        self._cancel.clear()

    def cancelled(self) -> bool:
        return self._cancel.is_set()


class PrinterScanner:
    def __init__(
        self,
        config: SnmpConfig,
        log: LogFn | None = None,
        progress: ProgressFn | None = None,
        controller: ScanController | None = None,
    ):
        self.config = config
        self.client = SnmpClient(config)
        self.log = log or (lambda message: None)
        self.progress = progress or (lambda label, done, total: None)
        self.controller = controller or ScanController()

    def test_connection(self) -> list:
        self.log(f"Testing SNMP connection to {self.config.ip}:{self.config.port} using {self.config.version}.")
        started = time.perf_counter()
        result = self.client.get_many(
            ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0"],
            source="identity",
            root="identity",
        )
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        self.log(f"Connection OK in {elapsed_ms} ms.")
        return [item for item in result if item.oid != "responseTimeMs"]

    def scan_identity(self) -> ScanResult:
        result = ScanResult(config=self.config)
        self._scan_identity_into(result)
        self._finalize(result)
        return result

    def scan_standard(self) -> ScanResult:
        result = ScanResult(config=self.config)
        self._scan_identity_into(result)
        self._scan_standard_into(result)
        self._finalize(result)
        return result

    def scan_vendor(self) -> ScanResult:
        result = ScanResult(config=self.config)
        self._scan_identity_into(result)
        self._scan_vendor_into(result)
        self._finalize(result)
        return result

    def full_scan(self) -> ScanResult:
        result = ScanResult(config=self.config)
        self._scan_identity_into(result)
        if not self.controller.cancelled():
            self._scan_standard_into(result)
        if not self.controller.cancelled():
            self._scan_vendor_into(result)
        self._finalize(result)
        return result

    def write(self, result: ScanResult) -> str:
        path = write_reports(result)
        self.log(f"Wrote scan report folder: {path}")
        return str(path)

    def _scan_identity_into(self, result: ScanResult) -> None:
        self.log("Scanning identity OIDs.")
        try:
            result.identity = self.client.get_many(IDENTITY_OIDS.keys(), source="identity", root="identity")
        except SnmpError as exc:
            result.errors.append(str(exc))
            self.log(f"Identity scan error: {exc}")
        self._classify_identity(result)
        self.progress("identity", len(result.identity), len(IDENTITY_OIDS))

    def _scan_standard_into(self, result: ScanResult) -> None:
        total = len(STANDARD_ROOTS)
        for idx, (root, label) in enumerate(STANDARD_ROOTS.items(), start=1):
            if self.controller.cancelled():
                result.cancelled = True
                self.log("Scan cancelled before next standard root.")
                break
            self.log(f"Walking standard root {root} ({label}).")
            try:
                walked = self.client.walk(root, "standard", self.config.max_oids_per_root, self.controller.cancelled)
                result.standard.extend(walked)
                self.log(f"Standard root {root}: {len(walked)} OIDs.")
            except SnmpError as exc:
                result.errors.append(f"{root}: {exc}")
                self.log(f"Standard root {root} error: {exc}")
            self.progress("standard", idx, total)

    def _scan_vendor_into(self, result: ScanResult) -> None:
        vendor_root = self._vendor_root(result)
        if not vendor_root:
            self.log("No vendor root detected; vendor scan skipped.")
            return
        if self.controller.cancelled():
            result.cancelled = True
            self.log("Scan cancelled before vendor root.")
            return
        self.log(f"Walking vendor root {vendor_root}.")
        try:
            walked = self.client.walk(vendor_root, "vendor", self.config.max_oids_per_root, self.controller.cancelled)
            result.vendor.extend(walked)
            if not walked:
                result.errors.append(f"{vendor_root}: no data returned")
                self.log("Vendor tree returned no data; standard report will still be written.")
            else:
                self.log(f"Vendor root {vendor_root}: {len(walked)} OIDs.")
        except SnmpError as exc:
            result.errors.append(f"{vendor_root}: {exc}")
            self.log(f"Vendor root {vendor_root} error: {exc}")
        self.progress("vendor", len(result.vendor), self.config.max_oids_per_root)

    def _vendor_root(self, result: ScanResult) -> str | None:
        if self.config.vendor in VENDOR_ROOTS:
            return VENDOR_ROOTS[self.config.vendor]
        if result.vendor_detected in VENDOR_ROOTS:
            return VENDOR_ROOTS[result.vendor_detected]
        sys_object_id = find_identity_value(result.identity, "sysObjectID")
        return enterprise_root_from_sys_object_id(sys_object_id)

    def _classify_identity(self, result: ScanResult) -> None:
        sys_descr = find_identity_value(result.identity, "sysDescr")
        sys_object_id = find_identity_value(result.identity, "sysObjectID")
        sys_name = find_identity_value(result.identity, "sysName")
        result.vendor_detected = detect_vendor(sys_descr, sys_object_id, result.config.vendor)
        result.model = guess_model(sys_descr, sys_name)
        serial = find_identity_value(result.identity, "prtGeneralSerialNumber")
        if serial:
            result.serial = serial

    def _finalize(self, result: ScanResult) -> None:
        self._classify_identity(result)
        result.decoded_metrics = decode_metrics(result.all_raw())
        for metric in result.decoded_metrics:
            if metric.metricName == "serial" and metric.decodedValue:
                result.serial = str(metric.decodedValue)
        result.ended_at = utc_now()
        if self.controller.cancelled():
            result.cancelled = True
            result.errors.append("Scan cancelled by user; partial report written.")
