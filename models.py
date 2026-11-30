"""Core data models shared across the scanner."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

__all__ = [
 "DeviceType",
 "ServiceState",
 "Severity",
 "Protocol",
 "AuthScheme",
 "Credential",
 "Service",
 "Endpoint",
 "Finding",
 "Device",
 "ScanTarget",
 "ScanResult",
]

class DeviceType(str, Enum):
 UNKNOWN = "unknown"
 CAMERA = "camera"
 NVR = "nvr"
 DVR = "dvr"
 ROUTER = "router"
 SWITCH = "switch"
 PRINTER = "printer"
 NAS = "nas"
 IOT = "iot"
 SERVER = "server"

class ServiceState(str, Enum):
 OPEN = "open"
 CLOSED = "closed"
 FILTERED = "filtered"
 UNKNOWN = "unknown"


class Severity(str, Enum):
 INFO = "info"
 LOW = "low"
 MEDIUM = "medium"
 HIGH = "high"
 CRITICAL = "critical"

class Protocol(str, Enum):
 TCP = "tcp"
 UDP = "udp"


class AuthScheme(str, Enum):
 NONE = "none"
 BASIC = "basic"
 DIGEST = "digest"
 BEARER = "bearer"
 FORM = "form"
 ONVIF = "onvif"
 RTSP = "rtsp"
 UNKNOWN = "unknown"


def _filter_fields(cls: type, data: Dict[str, Any]) -> Dict[str, Any]:
 """Drop unknown keys so from_dict never explodes on schema drift."""
 return {k: v for k, v in data.items() if k in cls.__dataclass_fields__}

@dataclass
class Credential:
 username: str
 password: str
 realm: Optional[str] = None
 source: str = "bruteforce"
 verified: bool = False

 def masked(self) -> str:
     return f"{self.username}:{'*' * len(self.password) if self.password else ''}"

 def to_dict(self) -> Dict[str, Any]:
     return asdict(self)

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "Credential":
     return cls(**_filter_fields(cls, data))

@dataclass
class Service:
 port: int
 protocol: str = "tcp"
 name: Optional[str] = None
 banner: Optional[str] = None
 product: Optional[str] = None
 version: Optional[str] = None
 state: ServiceState = ServiceState.UNKNOWN
 tls: bool = False
 extra: Dict[str, Any] = field(default_factory=dict)

 def to_dict(self) -> Dict[str, Any]:
     d = asdict(self)
     d["state"] = self.state.value
     return d

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "Service":
     data = dict(data)
     if "state" in data and not isinstance(data["state"], ServiceState):
         data["state"] = ServiceState(data["state"])
         return cls(**_filter_fields(cls, data))

@dataclass
class Endpoint:
 url: str
 method: str = "GET"
 status: int = 0
 content_type: Optional[str] = None
 title: Optional[str] = None
 server: Optional[str] = None
 auth_scheme: Optional[str] = None
 snapshot: bool = False
 stream: bool = False

 def to_dict(self) -> Dict[str, Any]:
     return asdict(self)

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "Endpoint":
     return cls(**_filter_fields(cls, data))

@dataclass
class Finding:
 key: str
 title: str
 severity: Severity = Severity.INFO
 description: str = ""
 evidence: Optional[str] = None
 cve: Optional[str] = None
 references: List[str] = field(default_factory=list)

 def to_dict(self) -> Dict[str, Any]:
     d = asdict(self)
     d["severity"] = self.severity.value
     return d

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "Finding":
     data = dict(data)
     if "severity" in data and not isinstance(data["severity"], Severity):
         data["severity"] = Severity(data["severity"])
         return cls(**_filter_fields(cls, data))

@dataclass
class Device:
 ip: str
 mac: Optional[str] = None
 hostname: Optional[str] = None
 vendor: Optional[str] = None
 model: Optional[str] = None
 firmware: Optional[str] = None
 device_type: DeviceType = DeviceType.UNKNOWN
 os: Optional[str] = None
 services: List[Service] = field(default_factory=list)
 endpoints: List[Endpoint] = field(default_factory=list)
 credentials: List[Credential] = field(default_factory=list)
 findings: List[Finding] = field(default_factory=list)
 tags: List[str] = field(default_factory=list)
 first_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
 last_seen: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

 @property
 def ip_obj(self) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
     return ipaddress.ip_address(self.ip)

 @property
 def open_ports(self) -> List[int]:
     return [s.port for s in self.services if s.state == ServiceState.OPEN]

 @property
 def is_camera_like(self) -> bool:
     return self.device_type in (
     DeviceType.CAMERA,
     DeviceType.NVR,
     DeviceType.DVR,
     )

 def add_service(self, service: Service) -> None:
     for existing in self.services:
         if existing.port == service.port and existing.protocol == service.protocol:
             existing.state = service.state
             existing.banner = service.banner or existing.banner
             existing.product = service.product or existing.product
             existing.version = service.version or existing.version
             existing.extra.update(service.extra)
             return
             self.services.append(service)

 def add_credential(self, cred: Credential) -> None:
     for existing in self.credentials:
         if existing.username == cred.username and existing.password == cred.password:
             existing.verified = existing.verified or cred.verified
             return
             self.credentials.append(cred)

 def add_finding(self, finding: Finding) -> None:
     for existing in self.findings:
         if existing.key == finding.key:
             return
             self.findings.append(finding)

 def merge(self, other: "Device") -> None:
     """Fold another Device into this one without losing data."""
     self.mac = self.mac or other.mac
     self.hostname = self.hostname or other.hostname
     self.vendor = self.vendor or other.vendor
     self.model = self.model or other.model
     self.firmware = self.firmware or other.firmware
     if self.device_type == DeviceType.UNKNOWN:
         self.device_type = other.device_type
         self.os = self.os or other.os
         for service in other.services:
             self.add_service(service)
             for endpoint in other.endpoints:
                 self.endpoints.append(endpoint)
                 for cred in other.credentials:
                     self.add_credential(cred)
                     for finding in other.findings:
                         self.add_finding(finding)
                         for tag in other.tags:
                             if tag not in self.tags:
                                 self.tags.append(tag)
                                 if other.last_seen > self.last_seen:
                                     self.last_seen = other.last_seen

 def to_dict(self) -> Dict[str, Any]:
     return {
     "ip": self.ip,
     "mac": self.mac,
     "hostname": self.hostname,
     "vendor": self.vendor,
     "model": self.model,
     "firmware": self.firmware,
     "device_type": self.device_type.value,
     "os": self.os,
     "services": [s.to_dict() for s in self.services],
     "endpoints": [e.to_dict() for e in self.endpoints],
     "credentials": [c.to_dict() for c in self.credentials],
     "findings": [f.to_dict() for f in self.findings],
     "tags": list(self.tags),
     "first_seen": self.first_seen.isoformat(),
     "last_seen": self.last_seen.isoformat(),
     }

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "Device":
     data = dict(data)
     services = [Service.from_dict(s) for s in data.pop("services", [])]
     endpoints = [Endpoint.from_dict(e) for e in data.pop("endpoints", [])]
     credentials = [Credential.from_dict(c) for c in data.pop("credentials", [])]
     findings = [Finding.from_dict(f) for f in data.pop("findings", [])]
     if "device_type" in data and not isinstance(data["device_type"], DeviceType):
         data["device_type"] = DeviceType(data["device_type"])
         for key in ("first_seen", "last_seen"):
             value = data.get(key)
             if isinstance(value, str):
                 data[key] = datetime.fromisoformat(value)
                 device = cls(**_filter_fields(cls, data))
                 device.services = services
                 device.endpoints = endpoints
                 device.credentials = credentials
                 device.findings = findings
                 return device

@dataclass
class ScanTarget:
 host: str
 ports: Optional[List[int]] = None
 protocol: str = "tcp"
 timeout: float = 3.0
 concurrency: int = 128

 def to_dict(self) -> Dict[str, Any]:
     return asdict(self)

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "ScanTarget":
     return cls(**_filter_fields(cls, data))

@dataclass
class ScanResult:
 target: ScanTarget
 devices: List[Device] = field(default_factory=list)
 started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
 finished_at: Optional[datetime] = None
 errors: List[str] = field(default_factory=list)

 @property
 def duration_s(self) -> float:
     end = self.finished_at or datetime.now(timezone.utc)
     return (end - self.started_at).total_seconds()

 def finish(self) -> None:
     self.finished_at = datetime.now(timezone.utc)

 def to_dict(self) -> Dict[str, Any]:
     return {
     "target": self.target.to_dict(),
     "devices": [d.to_dict() for d in self.devices],
     "started_at": self.started_at.isoformat(),
     "finished_at": self.finished_at.isoformat() if self.finished_at else None,
     "duration_s": round(self.duration_s, 3),
     "errors": list(self.errors),
     }

 @classmethod
 def from_dict(cls, data: Dict[str, Any]) -> "ScanResult":
     data = dict(data)
     target = ScanTarget.from_dict(data.pop("target"))
     devices = [Device.from_dict(d) for d in data.pop("devices", [])]
     for key in ("started_at", "finished_at"):
         value = data.get(key)
         if isinstance(value, str):
             data[key] = datetime.fromisoformat(value)
             data.pop("duration_s", None)
             result = cls(target=target, **_filter_fields(cls, data))
             result.devices = devices
             return result