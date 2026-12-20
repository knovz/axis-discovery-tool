"""Command-line interface: ``axis discover``, ``info``, ``params``, ``restart``..."""
from __future__ import annotations

import argparse
import csv
import getpass
import json
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor

from . import __version__
from .discover import METHODS, discover, parse_targets
from .vapix import Camera, VapixError

COLUMNS = [("ip", "IP"), ("mac", "MAC"), ("model", "Model"), ("firmware", "Firmware"),
           ("name", "Name"), ("methods", "Found by"), ("ips", "Other IPs")]


def _cell(d: dict, key: str) -> str:
    if key == "methods":
        return ",".join(d[key])
    if key == "ips":
        return ",".join(ip for ip in d[key] if ip != d["ip"]) or "-"
    return str(d[key] or "-")


def _row(d: dict) -> list[str]:
    return [_cell(d, k) for k, _ in COLUMNS]


def print_grid(header: list[str], rows: list[list[str]]) -> None:
    table = [header] + rows
    widths = [max(len(r[i]) for r in table) for i in range(len(header))]
    for n, r in enumerate(table):
        print("  ".join(c.ljust(w) for c, w in zip(r, widths)).rstrip())
        if n == 0:
            print("  ".join("-" * w for w in widths))


def print_table(rows: list[dict]) -> None:
    if not rows:
        print("No devices found.", file=sys.stderr)
        return
    print_grid([h for _, h in COLUMNS], [_row(r) for r in rows])
    print(f"\n{len(rows)} device(s)", file=sys.stderr)


def cmd_discover(args: argparse.Namespace) -> int:
    methods = [m.strip() for m in args.methods.split(",") if m.strip()]
    bad = [m for m in methods if m not in METHODS]
    if bad:
        print(f"unknown method(s): {', '.join(bad)}; choose from {', '.join(METHODS)}",
              file=sys.stderr)
        return 2

    targets: list[str] = []
    for spec in args.scan or []:
        try:
            targets += parse_targets(spec)
        except ValueError as e:
            print(f"bad --scan value {spec!r}: {e}", file=sys.stderr)
            return 2
    if len(targets) > 65536:
        print(f"--scan covers {len(targets)} addresses; limit is 65536", file=sys.stderr)
        return 2

    if not args.quiet:
        what = ", ".join(methods) or "no multicast"
        extra = f" + HTTP scan of {len(targets)} address(es)" if targets else ""
        print(f"Searching ({what}{extra})...", file=sys.stderr)

    devices = discover(
        methods=methods, timeout=args.timeout, interface=args.interface,
        scan_targets=targets, scan_timeout=args.scan_timeout,
        do_enrich=not args.no_enrich, include_all=args.all,
    )
    rows = [d.to_dict() for d in devices]

    if args.format == "json":
        json.dump(rows, sys.stdout, indent=2)
        print()
    elif args.format == "csv":
        keys = list(rows[0]) if rows else [k for k, _ in COLUMNS]
        w = csv.DictWriter(sys.stdout, fieldnames=keys)
        w.writeheader()
        for r in rows:
            w.writerow({**r, "methods": ",".join(r["methods"]), "ips": ",".join(r["ips"])})
    else:
        print_table(rows)
    return 0


# ---------------------------------------------------------------- management

def _password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    env = os.environ.get("AXIS_PASSWORD")
    if env is not None:
        return env
    if not sys.stdin.isatty():
        raise SystemExit("no password: set AXIS_PASSWORD or use --password")
    return getpass.getpass(f"Password for {args.user}: ")


def _cameras(args: argparse.Namespace, hosts: list[str]) -> list[Camera]:
    pw = _password(args)
    return [Camera(h, args.user, pw, timeout=args.http_timeout) for h in hosts]


def _confirm(args: argparse.Namespace, question: str) -> bool:
    if args.yes:
        return True
    if not sys.stdin.isatty():
        print("refusing without confirmation: add --yes", file=sys.stderr)
        return False
    return input(f"{question} [y/N] ").strip().lower() in ("y", "yes")


def _run_all(cameras: list[Camera], action) -> int:
    """Run action(camera) on every camera in parallel; report per host."""
    failures = 0
    with ThreadPoolExecutor(max_workers=16) as pool:
        futures = [(c, pool.submit(action, c)) for c in cameras]
        for cam, fut in futures:
            try:
                fut.result()
                print(f"{cam.host}: OK")
            except VapixError as e:
                failures += 1
                print(f"{cam.host}: error: {e}", file=sys.stderr)
    return 1 if failures else 0


INFO_COLUMNS = [("host", "Host"), ("model", "Model"), ("firmware", "Firmware"),
                ("build_date", "Build date"), ("serial", "Serial"),
                ("hostname", "Hostname"), ("network", "Network"), ("time", "Clock")]


def cmd_info(args: argparse.Namespace) -> int:
    hosts = args.hosts
    if not hosts:
        if not args.quiet:
            print("No hosts given: discovering...", file=sys.stderr)
        hosts = [d.ip for d in discover(timeout=args.timeout, do_enrich=False)]
        if not hosts:
            print("No devices found.", file=sys.stderr)
            return 1
    cameras = _cameras(args, hosts)

    def fetch(cam: Camera) -> dict:
        try:
            return cam.info()
        except VapixError as e:
            return {"host": cam.host, "error": str(e)}

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(fetch, cameras))

    if args.format == "json":
        json.dump(results, sys.stdout, indent=2)
        print()
    else:
        rows = []
        for r in results:
            if "error" in r:
                rows.append([r["host"], f"error: {r['error']}"] + [""] * (len(INFO_COLUMNS) - 2))
                continue
            net = f"{r['ip']}/{r['netmask']}" if r["ip"] else ""
            if r["gateway"]:
                net += f" gw {r['gateway']}"
            if r["dhcp"]:
                net += f" ({'dhcp' if r['dhcp'].lower() == 'dhcp' else 'static'})"
            r = {**r, "network": net.strip()}
            rows.append([str(r.get(k) or "-") for k, _ in INFO_COLUMNS])
        print_grid([h for _, h in INFO_COLUMNS], rows)
    return 1 if any("error" in r for r in results) else 0


def cmd_params_get(args: argparse.Namespace) -> int:
    (cam,) = _cameras(args, [args.host])
    try:
        params = cam.get_params(args.groups or None)
    except VapixError as e:
        print(f"{cam.host}: error: {e}", file=sys.stderr)
        return 1
    if args.format == "json":
        json.dump(params, sys.stdout, indent=2)
        print()
    else:
        for k, v in params.items():
            print(f"{k}={v}")
    return 0


def cmd_params_set(args: argparse.Namespace) -> int:
    values = {}
    for item in args.assignments:
        name, sep, value = item.partition("=")
        if not sep or not name:
            print(f"expected NAME=VALUE, got {item!r}", file=sys.stderr)
            return 2
        values[name.removeprefix("root.")] = value
    cameras = _cameras(args, args.hosts)
    return _run_all(cameras, lambda c: c.set_params(values))


def cmd_restart(args: argparse.Namespace) -> int:
    if not _confirm(args, f"Restart {', '.join(args.hosts)}?"):
        return 1
    return _run_all(_cameras(args, args.hosts), lambda c: c.restart())


def cmd_factory_default(args: argparse.Namespace) -> int:
    kind = ("HARD factory default (network settings are reset too; the device may "
            "become unreachable)" if args.hard
            else "factory default (network settings are kept)")
    if not _confirm(args, f"{kind} on {', '.join(args.hosts)}?"):
        return 1
    return _run_all(_cameras(args, args.hosts), lambda c: c.factory_default(args.hard))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="axis", description="Discover Axis network cameras.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="log progress (-vv for debug detail)")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("discover", help="find Axis devices",
                       description="Find Axis devices with mDNS, WS-Discovery and SSDP "
                                   "on the local segment, plus an optional HTTP scan "
                                   "of address ranges (works across routers).")
    d.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="seconds to listen for multicast replies (default 3)")
    d.add_argument("-m", "--methods", default="mdns,wsd,ssdp",
                   help="comma-separated: mdns,wsd,ssdp (default all; '' for none)")
    d.add_argument("-s", "--scan", action="append", metavar="RANGE",
                   help="also probe these addresses over HTTP: CIDR (198.51.100.0/24), "
                        "range (198.51.100.10-60) or single IP; repeatable")
    d.add_argument("--scan-timeout", type=float, default=1.0,
                   help="per-host connect timeout for --scan (default 1)")
    d.add_argument("-i", "--interface", metavar="IP",
                   help="local IPv4 address to send multicast from")
    d.add_argument("--no-enrich", action="store_true",
                   help="don't query each device over HTTP for model/firmware")
    d.add_argument("-a", "--all", action="store_true",
                   help="also list non-Axis ONVIF devices found by WS-Discovery")
    d.add_argument("-f", "--format", choices=("table", "json", "csv"), default="table")
    d.add_argument("-q", "--quiet", action="store_true", help="no status messages")
    d.set_defaults(func=cmd_discover)

    auth = argparse.ArgumentParser(add_help=False)
    auth.add_argument("-u", "--user", default=os.environ.get("AXIS_USER", "root"),
                      help="VAPIX user (default $AXIS_USER or root)")
    auth.add_argument("--password", help="password (prefer $AXIS_PASSWORD or the prompt: "
                                         "this one is visible to other local users)")
    auth.add_argument("--http-timeout", type=float, default=10.0, help=argparse.SUPPRESS)

    i = sub.add_parser("info", parents=[auth], help="model, firmware and network settings",
                       description="Show model, firmware, serial number, network "
                                   "settings and clock. With no HOST, discovers devices "
                                   "first and queries all of them.")
    i.add_argument("hosts", nargs="*", metavar="HOST")
    i.add_argument("-t", "--timeout", type=float, default=3.0,
                   help="discovery time when no HOST is given (default 3)")
    i.add_argument("-f", "--format", choices=("table", "json"), default="table")
    i.add_argument("-q", "--quiet", action="store_true")
    i.set_defaults(func=cmd_info)

    pr = sub.add_parser("params", help="read or change device parameters")
    psub = pr.add_subparsers(dest="params_command", required=True)
    g = psub.add_parser("get", parents=[auth], help="list parameters",
                        description="List parameters, e.g. 'axis params get HOST Network "
                                    "Time'. Without GROUP, lists everything.")
    g.add_argument("host", metavar="HOST")
    g.add_argument("groups", nargs="*", metavar="GROUP",
                   help="group or parameter name, e.g. Network or Network.HostName")
    g.add_argument("-f", "--format", choices=("text", "json"), default="text")
    g.set_defaults(func=cmd_params_get)
    s = psub.add_parser("set", parents=[auth], help="change parameters",
                        description="Change parameters on one or more devices, e.g. "
                                    "'axis params set HOST Network.HostName=cam1'. "
                                    "Separate several hosts with commas.")
    s.add_argument("hosts", type=lambda v: [h for h in v.split(",") if h],
                   metavar="HOST[,HOST...]")
    s.add_argument("assignments", nargs="+", metavar="NAME=VALUE")
    s.set_defaults(func=cmd_params_set)

    r = sub.add_parser("restart", parents=[auth], help="restart devices")
    r.add_argument("hosts", nargs="+", metavar="HOST")
    r.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    r.set_defaults(func=cmd_restart)

    fd = sub.add_parser("factory-default", parents=[auth], help="reset devices to defaults",
                        description="Reset to factory defaults. By default the network "
                                    "settings are kept; --hard resets them too.")
    fd.add_argument("hosts", nargs="+", metavar="HOST")
    fd.add_argument("--hard", action="store_true", help="also reset network settings")
    fd.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    fd.set_defaults(func=cmd_factory_default)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    level = [logging.WARNING, logging.INFO, logging.DEBUG][min(args.verbose, 2)]
    logging.basicConfig(level=level, format="%(levelname)s %(name)s: %(message)s")
    if args.verbose < 2:
        logging.getLogger("zeroconf").setLevel(logging.ERROR)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
