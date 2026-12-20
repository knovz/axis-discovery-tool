# Axis discovery tool

Finds Axis network cameras on a LAN. It is a Python rewrite of the C
[`axisdiscovery`](https://github.com/johanfagerstroem/axisdiscovery) tool (SSDP only), extended with more discovery methods. It runs
on Linux, macOS and Windows.

| Method | Reaches | Notes |
| --- | --- | --- |
| `mdns` | local segment | Bonjour `_axis-video._tcp`, on by default on Axis devices |
| `wsd` | local segment | WS-Discovery / ONVIF; `--all` also lists non-Axis cameras |
| `ssdp` | local segment | UPnP, what the C tool used; often disabled by hardening |
| `--scan` | any routed network | HTTP probe of `/axis-cgi/basicdeviceinfo.cgi`, no login needed |

The results of all methods are merged by MAC address. Each device found is then
queried over HTTP for its model and firmware. Firmware stays empty when the
device can't be reached by unicast, or when its firmware is too old to have
that API.

## Install

```sh
python3 -m venv .venv
.venv/bin/pip install -e .  # Windows: .venv\Scripts\pip install -e .
```

## Use

```sh
.venv/bin/axis discover                         # mDNS + WS-Discovery + SSDP, 3 s
.venv/bin/axis discover --scan 198.51.100.0/24  # also probe another subnet
.venv/bin/axis discover --scan 198.51.100.10-60 --scan 203.0.113.20
.venv/bin/axis discover -m mdns -t 5 -f json    # one method, longer wait, JSON
.venv/bin/axis discover -i 192.0.2.100          # choose the interface on multi-homed hosts
.venv/bin/axis -v discover                      # show what each method found
```

Output formats: `table` (default), `json`, `csv`. Without installing the
package, `python -m axistool discover` works from this folder.

## Manage

These commands use the classic VAPIX 3 CGIs, so they work on old firmware and
on current AXIS OS. They log in with HTTP Digest, so the password is never sent
in clear text. The user defaults to `root` (or `$AXIS_USER`). The password is
read from `$AXIS_PASSWORD`, or asked for.

```sh
.venv/bin/axis info                                         # discover, then query every camera
.venv/bin/axis info 192.0.2.10 192.0.2.11 -f json
.venv/bin/axis params get 192.0.2.10 Network Time
.venv/bin/axis params set 192.0.2.10 Network.HostName=cam-lobby
.venv/bin/axis params set 192.0.2.10,192.0.2.11 NAME=VALUE  # several hosts
.venv/bin/axis restart 192.0.2.10                           # asks first; -y to skip
.venv/bin/axis factory-default 192.0.2.10                   # keeps network settings
.venv/bin/axis factory-default --hard 192.0.2.10            # resets them too
```

A rejected password is not retried, so the tool won't trigger lockouts.

## Notes

- Multicast discovery can find cameras your PC can't reach, for example
  cameras on another subnet but on the same switch. The *Other IPs* column
  lists every address seen. To reach such a camera, add an address on its
  subnet to your interface, e.g.
  `sudo ip addr add 198.51.100.200/24 dev eth0`.
- `--scan` needs a route to the target network. A /24 takes a few seconds.

## Disclaimer

This software has no affiliation with Axis Communications AB.
