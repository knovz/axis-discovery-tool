"""Find Axis devices on the network.

Methods (all but ``scan`` reach only the local network segment):

  mdns  Bonjour query for _axis-video._tcp (needs the zeroconf package)
  wsd   WS-Discovery / ONVIF probe on UDP 3702
  ssdp  UPnP M-SEARCH on UDP 1900 (what the original C tool did)
  scan  HTTP probe of /axis-cgi/basicdeviceinfo.cgi over an address range;
        works across routers and VLANs
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import logging
import re
import socket
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, fields
from typing import Callable, Iterable

log = logging.getLogger(__name__)

# MAC prefixes (OUIs) registered to Axis Communications.
AXIS_OUIS = {"00:40:8C", "AC:CC:8E", "B8:A4:4F", "E8:27:25"}

MCAST_ADDR = "239.255.255.250"


@dataclass
class Device:
    ip: str
    mac: str = ""
    model: str = ""
    name: str = ""
    firmware: str = ""
    serial: str = ""
    hostname: str = ""
    url: str = ""
    is_axis: bool = True
    methods: set = field(default_factory=set)
    ips: list = field(default_factory=list)  # every IPv4 address seen for the device

    def to_dict(self) -> dict:
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        d["methods"] = sorted(self.methods)
        return d


# ---------------------------------------------------------------- helpers

def normalize_mac(value: str) -> str:
    hexdigits = re.sub(r"[^0-9A-Fa-f]", "", value or "").upper()
    if len(hexdigits) != 12:
        return ""
    return ":".join(hexdigits[i:i + 2] for i in range(0, 12, 2))


def find_mac(text: str) -> str:
    """Return the first bare 12-hex-digit MAC (as Axis embeds it) in text."""
    m = re.search(r"(?<![0-9A-F])([0-9A-F]{12})(?![0-9A-F])", (text or "").upper())
    return normalize_mac(m.group(1)) if m else ""


def is_axis_mac(mac: str) -> bool:
    return mac[:8] in AXIS_OUIS


def _udp_socket(interface: str | None) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    if interface:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface))
        sock.bind((interface, 0))
    else:
        sock.bind(("", 0))
    return sock


def _collect_udp(sock: socket.socket, timeout: float) -> list[tuple[bytes, str]]:
    """Receive datagrams until the timeout runs out."""
    replies = []
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            break
        sock.settimeout(left)
        try:
            data, (ip, _port) = sock.recvfrom(65535)
        except socket.timeout:
            break
        except OSError as e:
            log.debug("recv error: %s", e)
            break
        replies.append((data, ip))
    return replies


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE  # cameras use self-signed certificates


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


_OPENER = urllib.request.build_opener(
    _NoRedirect, urllib.request.HTTPSHandler(context=_SSL_CTX))


# ---------------------------------------------------------------- SSDP

SSDP_TARGETS = ("urn:axis-com:service:BasicService:1", "urn:axis-com:service:*")


def discover_ssdp(timeout: float = 3.0, interface: str | None = None) -> list[Device]:
    mx = max(1, int(timeout) - 1)
    sock = _udp_socket(interface)
    try:
        for st in SSDP_TARGETS:
            msg = (
                "M-SEARCH * HTTP/1.1\r\n"
                f"HOST: {MCAST_ADDR}:1900\r\n"
                'MAN: "ssdp:discover"\r\n'
                f"MX: {mx}\r\n"
                f"ST: {st}\r\n\r\n"
            ).encode()
            for dest in (MCAST_ADDR, "255.255.255.255"):
                try:
                    sock.sendto(msg, (dest, 1900))
                except OSError as e:
                    log.debug("ssdp send to %s failed: %s", dest, e)
        replies = _collect_udp(sock, timeout)
    finally:
        sock.close()

    found: dict[str, dict] = {}
    for data, ip in replies:
        text = data.decode("utf-8", "replace")
        if "axis" not in text.lower():
            continue
        headers = {}
        for line in text.split("\r\n")[1:]:
            k, sep, v = line.partition(":")
            if sep:
                headers[k.strip().lower()] = v.strip()
        found.setdefault(ip, headers)

    def describe(item: tuple[str, dict]) -> Device:
        ip, headers = item
        dev = Device(ip=ip, mac=find_mac(headers.get("usn", "")), methods={"ssdp"})
        location = headers.get("location")
        host = urllib.parse.urlparse(location or "").hostname
        if host and host != ip:
            dev.ips.append(host)  # its description URL may use another address
        if location:
            try:
                with _OPENER.open(location, timeout=3) as r:
                    root = ET.fromstring(r.read())
                info = {}
                for el in root.iter():
                    tag = _local_name(el.tag)
                    if tag not in info and el.text and el.text.strip():
                        info[tag] = el.text.strip()
                dev.model = info.get("modelNumber", "")
                dev.name = info.get("friendlyName", "")
                dev.serial = info.get("serialNumber", "")
                dev.url = info.get("presentationURL", "")
                dev.mac = dev.mac or normalize_mac(dev.serial)
            except (OSError, ET.ParseError, ValueError) as e:
                log.debug("ssdp: cannot read %s: %s", location, e)
        return dev

    with ThreadPoolExecutor(max_workers=32) as pool:
        return list(pool.map(describe, found.items()))


# ---------------------------------------------------------------- mDNS

MDNS_TYPE = "_axis-video._tcp.local."


def discover_mdns(timeout: float = 3.0, interface: str | None = None) -> list[Device]:
    try:
        from zeroconf import InterfaceChoice, IPVersion, ServiceBrowser, Zeroconf
    except ImportError:
        log.warning("mdns skipped: the zeroconf package is not installed")
        return []

    names: set[str] = set()
    lock = threading.Lock()

    class Listener:
        def add_service(self, zc, type_, name):
            with lock:
                names.add(name)

        update_service = add_service

        def remove_service(self, zc, type_, name):
            pass

    zc = Zeroconf(
        interfaces=[interface] if interface else InterfaceChoice.All,
        ip_version=IPVersion.V4Only,
    )
    devices = []
    try:
        ServiceBrowser(zc, MDNS_TYPE, Listener())
        time.sleep(timeout)
        with lock:
            snapshot = sorted(names)
        for name in snapshot:
            info = zc.get_service_info(MDNS_TYPE, name, timeout=1500)
            if not info:
                continue
            props = {
                (k.decode(errors="replace") if isinstance(k, bytes) else str(k)).lower():
                (v.decode(errors="replace") if isinstance(v, bytes) else (v or ""))
                for k, v in (info.properties or {}).items()
            }
            instance = name[: -len(MDNS_TYPE) - 1] if name.endswith(MDNS_TYPE) else name
            mac = normalize_mac(props.get("macaddress", "")) or find_mac(instance)
            # Instance names look like "AXIS M3045-V - ACCC8E123456"
            model = ""
            m = re.match(r"AXIS\s+(\S+)", instance, re.I)
            if m:
                model = m.group(1)
            port = info.port or 80
            for ip in info.parsed_addresses(IPVersion.V4Only):
                devices.append(Device(
                    ip=ip, mac=mac, model=model, name=instance,
                    hostname=(info.server or "").rstrip("."),
                    url=f"http://{ip}{'' if port == 80 else f':{port}'}/",
                    methods={"mdns"},
                ))
    finally:
        zc.close()
    return devices


# ---------------------------------------------------------------- WS-Discovery

WSD_PROBE = """<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
 xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
 xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
 xmlns:dn="http://www.onvif.org/ver10/network/wsdl">
<e:Header>
<w:MessageID>uuid:{msg_id}</w:MessageID>
<w:To e:mustUnderstand="true">urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
<w:Action e:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
</e:Header>
<e:Body><d:Probe><d:Types>dn:NetworkVideoTransmitter</d:Types></d:Probe></e:Body>
</e:Envelope>"""


def discover_wsd(timeout: float = 3.0, interface: str | None = None) -> list[Device]:
    sock = _udp_socket(interface)
    try:
        msg = WSD_PROBE.format(msg_id=uuid.uuid4()).encode()
        for _ in range(2):  # UDP may drop one
            sock.sendto(msg, (MCAST_ADDR, 3702))
        replies = _collect_udp(sock, timeout)
    finally:
        sock.close()

    devices: dict[str, Device] = {}
    for data, ip in replies:
        try:
            root = ET.fromstring(data)
        except ET.ParseError:
            continue
        scopes, xaddrs = [], ""
        for el in root.iter():
            tag = _local_name(el.tag)
            if tag == "Scopes" and el.text:
                scopes += [urllib.parse.unquote(s) for s in el.text.split()]
            elif tag == "XAddrs" and el.text:
                xaddrs = el.text.split()[0]
        if not scopes and not xaddrs:
            continue
        dev = devices.setdefault(ip, Device(ip=ip, methods={"wsd"}))
        for s in scopes:
            low = s.lower()
            if "/name/" in low:
                dev.name = s.rsplit("/", 1)[-1]
            elif "/hardware/" in low:
                dev.model = s.rsplit("/", 1)[-1]
            elif "/mac/" in low:
                dev.mac = normalize_mac(s.rsplit("/", 1)[-1])
        dev.mac = dev.mac or find_mac(" ".join(scopes))
        dev.is_axis = "axis" in " ".join(scopes).lower() or is_axis_mac(dev.mac)
        if xaddrs:
            p = urllib.parse.urlparse(xaddrs)
            dev.url = f"{p.scheme}://{p.netloc}/"
    return list(devices.values())


# ---------------------------------------------------------------- HTTP probe

def _port_open(ip: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def probe_http(ip: str, timeout: float = 1.0) -> Device | None:
    """Ask a host whether it is an Axis device. No credentials needed."""
    body = json.dumps({"apiVersion": "1.0", "method": "getAllUnrestrictedProperties"}).encode()
    for scheme, port in (("http", 80), ("https", 443)):
        if not _port_open(ip, port, timeout):
            continue
        url = f"{scheme}://{ip}/axis-cgi/basicdeviceinfo.cgi"
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
        try:
            with _OPENER.open(req, timeout=max(timeout, 2.0)) as r:
                props = json.load(r)["data"]["propertyList"]
        except urllib.error.HTTPError as e:
            if 300 <= e.code < 400:
                continue  # probably redirected to https
            realm = e.headers.get("WWW-Authenticate", "")
            if e.code in (401, 403) and "axis" in realm.lower():
                # Older firmware: the API needs a login, but the realm gives it away.
                return Device(ip=ip, mac=find_mac(realm), url=f"{scheme}://{ip}/",
                              methods={"scan"})
            return None
        except (OSError, http.client.HTTPException, ValueError, KeyError, TypeError) as e:
            log.debug("probe %s: %s", url, e)
            continue
        if "axis" not in (props.get("Brand", "") + props.get("ProdFullName", "")).lower():
            return None
        serial = props.get("SerialNumber", "")
        return Device(
            ip=ip, mac=normalize_mac(serial), serial=serial,
            model=props.get("ProdNbr", ""), name=props.get("ProdFullName", ""),
            firmware=props.get("Version", ""), url=f"{scheme}://{ip}/",
            methods={"scan"},
        )
    return None


def parse_targets(spec: str) -> list[str]:
    """Accept a CIDR (198.51.100.0/24), a range (198.51.100.10-198.51.100.50
    or 198.51.100.10-50) or a single IP."""
    spec = spec.strip()
    if "-" in spec:
        start_s, end_s = spec.split("-", 1)
        start = ipaddress.IPv4Address(start_s)
        if "." not in end_s:
            end_s = start_s.rsplit(".", 1)[0] + "." + end_s
        end = ipaddress.IPv4Address(end_s)
        if end < start:
            raise ValueError(f"empty range: {spec}")
        return [str(ipaddress.IPv4Address(i)) for i in range(int(start), int(end) + 1)]
    net = ipaddress.IPv4Network(spec, strict=False)
    hosts = list(net.hosts()) or [net.network_address]
    return [str(h) for h in hosts]


def scan(targets: Iterable[str], timeout: float = 1.0, workers: int = 256,
         progress: Callable[[int, int], None] | None = None) -> list[Device]:
    targets = list(targets)
    results, done = [], 0

    def safe_probe(ip: str) -> Device | None:
        try:
            return probe_http(ip, timeout)
        except Exception as e:  # one odd host must not abort the scan
            log.debug("probe %s failed: %s", ip, e)
            return None

    with ThreadPoolExecutor(max_workers=workers) as pool:
        for dev in pool.map(safe_probe, targets):
            done += 1
            if progress:
                progress(done, len(targets))
            if dev:
                results.append(dev)
    return results


# ---------------------------------------------------------------- merge & enrich

def read_arp_table() -> dict[str, str]:
    """IP -> MAC from the OS neighbour cache (Linux only; empty elsewhere)."""
    table = {}
    try:
        with open("/proc/net/arp") as f:
            next(f)
            for line in f:
                parts = line.split()
                if len(parts) >= 4 and parts[2] != "0x0":
                    mac = normalize_mac(parts[3])
                    if mac and mac != "00:00:00:00:00:00":
                        table[parts[0]] = mac
    except OSError:
        pass
    return table


def _is_link_local(ip: str) -> bool:
    return ipaddress.IPv4Address(ip).is_link_local


def merge(devices: Iterable[Device]) -> list[Device]:
    """Combine the reports of different methods into one record per device."""
    devices = list(devices)
    ip_to_mac = {}
    for d in devices:
        if d.mac:
            for ip in [d.ip, *d.ips]:
                ip_to_mac.setdefault(ip, d.mac)
    merged: dict[str, Device] = {}
    for d in devices:
        key = d.mac or ip_to_mac.get(d.ip) or d.ip
        if key not in merged:
            merged[key] = Device(ip=d.ip, is_axis=False)
        m = merged[key]
        for f in fields(Device):
            if f.name in ("methods", "is_axis", "ips", "ip"):
                continue
            if not getattr(m, f.name) and getattr(d, f.name):
                setattr(m, f.name, getattr(d, f.name))
        m.methods |= d.methods
        m.is_axis = m.is_axis or d.is_axis
        for ip in [d.ip, *d.ips]:
            if ip not in m.ips:
                m.ips.append(ip)
    for m in merged.values():
        m.is_axis = m.is_axis or is_axis_mac(m.mac)
        # Prefer a configured address over a link-local (169.254.x.x) one.
        m.ips.sort(key=lambda ip: (_is_link_local(ip), ipaddress.IPv4Address(ip)))
        m.ip = m.ips[0]
        if m.url and urllib.parse.urlparse(m.url).hostname != m.ip:
            p = urllib.parse.urlparse(m.url)
            port = f":{p.port}" if p.port else ""
            m.url = f"{p.scheme}://{m.ip}{port}/"
    return list(merged.values())


def enrich(devices: list[Device], timeout: float = 1.0) -> None:
    """Fill in model/firmware/serial with an HTTP query to each device."""
    todo = [d for d in devices if d.is_axis and not d.firmware]
    with ThreadPoolExecutor(max_workers=32) as pool:
        def safe_probe(d: Device) -> Device | None:
            try:
                return probe_http(d.ip, timeout)
            except Exception as e:
                log.debug("enrich %s failed: %s", d.ip, e)
                return None

        for d, info in zip(todo, pool.map(safe_probe, todo)):
            if not info:
                continue
            for f in ("mac", "model", "firmware", "serial", "url"):
                if getattr(info, f) and (f in ("model", "firmware") or not getattr(d, f)):
                    setattr(d, f, getattr(info, f))
            if not d.name:
                d.name = info.name
    arp = read_arp_table()
    for d in devices:
        if not d.mac and d.ip in arp:
            d.mac = arp[d.ip]
            d.is_axis = d.is_axis or is_axis_mac(d.mac)


METHODS = {"mdns": discover_mdns, "wsd": discover_wsd, "ssdp": discover_ssdp}


def discover(methods: Iterable[str] = ("mdns", "wsd", "ssdp"), timeout: float = 3.0,
             interface: str | None = None, scan_targets: Iterable[str] = (),
             scan_timeout: float = 1.0, do_enrich: bool = True,
             include_all: bool = False) -> list[Device]:
    """Run the chosen methods in parallel and return merged, sorted results."""
    jobs = {name: (METHODS[name], (timeout, interface)) for name in methods}
    scan_targets = list(scan_targets)
    if scan_targets:
        jobs["scan"] = (scan, (scan_targets, scan_timeout))
    found: list[Device] = []
    with ThreadPoolExecutor(max_workers=len(jobs) or 1) as pool:
        futures = {name: pool.submit(fn, *args) for name, (fn, args) in jobs.items()}
        for name, fut in futures.items():
            try:
                res = fut.result()
                log.info("%s: %d device(s)", name, len(res))
                found += res
            except Exception as e:  # one failing method must not hide the others
                log.warning("%s failed: %s", name, e)
    devices = merge(found)
    if do_enrich:
        enrich(devices, scan_timeout)
    if not include_all:
        devices = [d for d in devices if d.is_axis]
    devices.sort(key=lambda d: ipaddress.IPv4Address(d.ip))
    return devices
