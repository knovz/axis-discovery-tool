"""Minimal VAPIX client for managing Axis devices.

Uses the classic VAPIX 3 CGIs (param.cgi, restart.cgi, factorydefault.cgi),
which exist on old firmware and on current AXIS OS alike. Authentication is
HTTP Digest only, so the password never crosses the network in clear text.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE  # cameras use self-signed certificates


class VapixError(Exception):
    pass


class _DigestOnce(urllib.request.HTTPDigestAuthHandler):
    """Digest auth that gives up after one rejected login.

    urllib's handler retries up to 6 times, which multiplies failed logins
    and can trip a device's brute-force protection.
    """

    def http_error_401(self, req, fp, code, msg, headers):
        stale = "stale=true" in (headers.get("WWW-Authenticate") or "").lower()
        if req.get_header("Authorization") and not stale:
            return None  # credentials already sent and refused
        return super().http_error_401(req, fp, code, msg, headers)


def _port_open(host: str, port: int, timeout: float) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


class Camera:
    def __init__(self, host: str, user: str, password: str, timeout: float = 10.0):
        if "://" in host:
            p = urllib.parse.urlparse(host)
            self.scheme, self.netloc = p.scheme, p.netloc
        else:
            self.scheme, self.netloc = "", host
        self.host = self.netloc
        self.timeout = timeout
        mgr = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        for scheme in ("http", "https"):
            mgr.add_password(None, f"{scheme}://{self.netloc}/", user, password)
        self._opener = urllib.request.build_opener(
            _DigestOnce(mgr),
            urllib.request.HTTPSHandler(context=_SSL_CTX),
        )

    # ------------------------------------------------------------ transport

    def _base(self) -> str:
        if not self.scheme:
            hostname = urllib.parse.urlparse(f"//{self.netloc}").hostname or self.netloc
            if ":" in self.netloc.rsplit("]", 1)[-1] or _port_open(hostname, 80, 3):
                self.scheme = "http"  # an explicit port, or port 80 answers
            elif _port_open(hostname, 443, 3):
                self.scheme = "https"
            else:
                raise VapixError("cannot connect (ports 80 and 443 closed or unreachable)")
        return f"{self.scheme}://{self.netloc}"

    def request(self, path: str, query: dict | None = None, data: bytes | None = None,
                headers: dict | None = None, timeout: float | None = None) -> str:
        url = self._base() + path
        if query:
            url += "?" + urllib.parse.urlencode(query, safe=",")
        req = urllib.request.Request(url, data=data, headers=headers or {})
        try:
            with self._opener.open(req, timeout=timeout or self.timeout) as r:
                charset = r.headers.get_content_charset() or "iso-8859-1"
                return r.read().decode(charset, "replace")
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise VapixError("authentication failed (wrong user or password?)") from None
            if e.code == 403:
                raise VapixError("forbidden: this user lacks the required rights") from None
            if e.code == 404:
                raise VapixError(f"{path} not supported by this device") from None
            raise VapixError(f"HTTP {e.code} {e.reason}") from None
        except urllib.error.URLError as e:
            raise VapixError(f"cannot connect: {e.reason}") from None
        except (OSError, http.client.HTTPException) as e:
            raise VapixError(f"connection error: {e}") from None

    # ------------------------------------------------------------ parameters

    def get_params(self, groups: list[str] | None = None) -> dict[str, str]:
        """Return parameters as {"Group.Name": value}, without the "root." prefix."""
        query = {"action": "list"}
        if groups:
            query["group"] = ",".join(groups)
        text = self.request("/axis-cgi/param.cgi", query)
        params, errors = {}, []
        for line in text.splitlines():
            if line.startswith("#"):
                errors.append(line.lstrip("# ").strip())
                continue
            name, sep, value = line.partition("=")
            if sep:
                params[name.removeprefix("root.")] = value
        if errors and not params:
            raise VapixError("; ".join(errors))
        return params

    def set_params(self, values: dict[str, str]) -> None:
        query = {"action": "update", **values}
        text = self.request("/axis-cgi/param.cgi", query).strip()
        if text != "OK":
            raise VapixError(text.lstrip("# ").strip() or "update failed")

    # ------------------------------------------------------------ actions

    def info(self) -> dict[str, str]:
        p = self.get_params(["Brand", "Properties", "Network"])

        def first(*names: str) -> str:
            return next((p[n] for n in names if p.get(n)), "")

        info = {
            "host": self.host,
            "model": first("Brand.ProdFullName", "Brand.ProdNbr"),
            "firmware": first("Properties.Firmware.Version"),
            "build_date": first("Properties.Firmware.BuildDate"),
            "serial": first("Properties.System.SerialNumber"),
            "hostname": first("Network.HostName"),
            "ip": first("Network.eth0.IPAddress", "Network.IPAddress"),
            "netmask": first("Network.eth0.SubnetMask", "Network.SubnetMask"),
            "gateway": first("Network.Routing.DefaultRouter", "Network.DefaultRouter"),
            "dhcp": first("Network.BootProto"),
            "time": "",
        }
        try:
            info["time"] = self.request("/axis-cgi/date.cgi", {"action": "get"}).strip()
        except VapixError:
            pass  # not every user may read the clock; the rest is still useful
        return info

    def restart(self) -> None:
        self.request("/axis-cgi/restart.cgi")

    def factory_default(self, hard: bool = False) -> None:
        """Soft keeps the network settings; hard resets them too (IP becomes DHCP/192.168.0.90)."""
        self.request("/axis-cgi/hardfactorydefault.cgi" if hard
                     else "/axis-cgi/factorydefault.cgi")
