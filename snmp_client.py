from __future__ import annotations

import asyncio
import time
from typing import Callable, Iterable

from pysnmp.hlapi.asyncio import (
    CommunityData,
    ContextData,
    ObjectIdentity,
    ObjectType,
    SnmpEngine,
    UdpTransportTarget,
    UsmUserData,
    get_cmd,
    walk_cmd,
    usm3DESEDEPrivProtocol,
    usmAesCfb128Protocol,
    usmDESPrivProtocol,
    usmHMACMD5AuthProtocol,
    usmHMACSHAAuthProtocol,
    usmHMAC192SHA256AuthProtocol,
    usmNoAuthProtocol,
    usmNoPrivProtocol,
)

from models import KNOWN_OID_NAMES, RawOid, SnmpConfig


class SnmpError(Exception):
    pass


class SnmpTimeout(SnmpError):
    pass


class SnmpAuthError(SnmpError):
    pass


def _contains_password(text: str, config: SnmpConfig) -> bool:
    secrets = [config.auth_password, config.privacy_password]
    if config.version in ("v1", "v2c"):
        secrets.append(config.community)
    return any(secret and secret in text for secret in secrets)


def _auth_protocol(name: str):
    normalized = name.upper()
    if normalized == "MD5":
        return usmHMACMD5AuthProtocol
    if normalized == "SHA256":
        return usmHMAC192SHA256AuthProtocol
    return usmHMACSHAAuthProtocol


def _priv_protocol(name: str):
    normalized = name.upper()
    if normalized == "DES":
        return usmDESPrivProtocol
    if normalized in ("3DES", "DESEDE"):
        return usm3DESEDEPrivProtocol
    return usmAesCfb128Protocol


def _credential(config: SnmpConfig):
    if config.version == "v1":
        return CommunityData(config.community, mpModel=0)
    if config.version == "v2c":
        return CommunityData(config.community, mpModel=1)

    level = config.security_level
    auth_proto = usmNoAuthProtocol
    priv_proto = usmNoPrivProtocol
    auth_key = None
    priv_key = None

    if level in ("authNoPriv", "authPriv"):
        auth_proto = _auth_protocol(config.auth_protocol)
        auth_key = config.auth_password
    if level == "authPriv":
        priv_proto = _priv_protocol(config.privacy_protocol)
        priv_key = config.privacy_password

    return UsmUserData(
        config.username,
        authKey=auth_key,
        privKey=priv_key,
        authProtocol=auth_proto,
        privProtocol=priv_proto,
    )


def _transport(config: SnmpConfig):
    return UdpTransportTarget.create((config.ip, config.port), timeout=config.timeout, retries=config.retries)


def _normalize_error(message: str, config: SnmpConfig) -> SnmpError:
    lower = message.lower()
    safe_message = message
    if _contains_password(safe_message, config):
        safe_message = "SNMP error contained a configured secret and was masked"
    if "timeout" in lower or "no response" in lower or "timed out" in lower:
        return SnmpTimeout(
            f"SNMP timeout from {config.ip}:{config.port}; check reachability, community, SNMP version, firewall, and printer SNMP settings."
        )
    if "authorization" in lower or "authentication" in lower or "unknown user" in lower or "not in time window" in lower:
        if config.version == "v3":
            return SnmpAuthError(
                "SNMPv3 authentication failed; check username, security level, auth protocol/password, and privacy protocol/password."
            )
        return SnmpAuthError("SNMP authorization failed; check community and SNMP version.")
    return SnmpError(safe_message)


def _decode_value(value) -> tuple[str, str, object]:
    type_name = value.__class__.__name__
    raw_value = pretty = value.prettyPrint()
    if type_name in ("Integer", "Integer32", "Counter32", "Counter64", "Gauge32", "Unsigned32", "TimeTicks"):
        try:
            return type_name, raw_value, int(value)
        except Exception:
            return type_name, raw_value, pretty
    if type_name == "OctetString":
        try:
            octets = bytes(value)
            if octets and any(b < 32 or b > 126 for b in octets):
                return type_name, raw_value, ":".join(f"{b:02x}" for b in octets)
        except Exception:
            pass
    return type_name, raw_value, pretty


def _oid_string(oid_obj) -> str:
    try:
        return ".".join(str(part) for part in oid_obj)
    except Exception:
        return oid_obj.prettyPrint()


def _oid_name(oid: str) -> str:
    if oid in KNOWN_OID_NAMES:
        return KNOWN_OID_NAMES[oid]
    parts = oid.split(".")
    for idx in range(len(parts) - 1, 0, -1):
        prefix = ".".join(parts[:idx])
        if prefix in KNOWN_OID_NAMES:
            return KNOWN_OID_NAMES[prefix]
    return "unknown"


def oid_under_root(oid: str, root: str) -> bool:
    return oid == root or oid.startswith(root + ".")


class SnmpClient:
    def __init__(self, config: SnmpConfig):
        self.config = config

    def get_many(self, oids: Iterable[str], source: str = "identity", root: str = "identity") -> list[RawOid]:
        return asyncio.run(self._get_many(oids, source, root))

    async def _get_many(self, oids: Iterable[str], source: str, root: str) -> list[RawOid]:
        results: list[RawOid] = []
        oid_list = list(oids)
        start = time.perf_counter()
        error_indication, error_status, error_index, var_binds = await get_cmd(
            SnmpEngine(),
            _credential(self.config),
            await _transport(self.config),
            ContextData(),
            *[ObjectType(ObjectIdentity(oid)) for oid in oid_list],
        )

        if error_indication:
            raise _normalize_error(str(error_indication), self.config)
        if error_status:
            index = int(error_index) - 1 if error_index else 0
            oid = oid_list[index] if index < len(oid_list) else "unknown"
            raise _normalize_error(f"{error_status.prettyPrint()} at {oid}", self.config)

        for oid_obj, value in var_binds:
            oid = _oid_string(oid_obj)
            value_type, raw_value, decoded = _decode_value(value)
            results.append(
                RawOid(
                    oid=oid,
                    name=_oid_name(oid),
                    type=value_type,
                    rawValue=raw_value,
                    decodedValue=decoded,
                    source=source,
                    root=root,
                )
            )
        response_ms = int((time.perf_counter() - start) * 1000)
        results.append(
            RawOid(
                oid="responseTimeMs",
                name="responseTimeMs",
                type="Gauge32",
                rawValue=str(response_ms),
                decodedValue=response_ms,
                source=source,
                root=root,
            )
        )
        return results

    def walk(
        self,
        root: str,
        source: str,
        max_oids: int,
        should_stop: Callable[[], bool] | None = None,
    ) -> list[RawOid]:
        return asyncio.run(self._walk(root, source, max_oids, should_stop))

    async def _walk(
        self,
        root: str,
        source: str,
        max_oids: int,
        should_stop: Callable[[], bool] | None = None,
    ) -> list[RawOid]:
        results: list[RawOid] = []
        iterator = walk_cmd(
            SnmpEngine(),
            _credential(self.config),
            await _transport(self.config),
            ContextData(),
            ObjectType(ObjectIdentity(root)),
            lexicographicMode=False,
        )

        async for error_indication, error_status, error_index, var_binds in iterator:
            if should_stop and should_stop():
                break
            if error_indication:
                raise _normalize_error(str(error_indication), self.config)
            if error_status:
                oid = "unknown"
                if error_index and int(error_index) - 1 < len(var_binds):
                    oid = var_binds[int(error_index) - 1][0].prettyPrint()
                raise _normalize_error(f"{error_status.prettyPrint()} at {oid}", self.config)

            for oid_obj, value in var_binds:
                oid = _oid_string(oid_obj)
                if not oid_under_root(oid, root):
                    return results
                value_type, raw_value, decoded = _decode_value(value)
                results.append(
                    RawOid(
                        oid=oid,
                        name=_oid_name(oid),
                        type=value_type,
                        rawValue=raw_value,
                        decodedValue=decoded,
                        source=source,
                        root=root,
                    )
                )
                if len(results) >= max_oids:
                    return results
        return results
