"""
Lab target allowlist — the safety boundary of the bench.

A generator may only fire at an address that falls inside one of the configured
lab scopes (default: RFC1918 ranges). Anything else is refused before the
generator is invoked. In "sealed" egress mode, public targets are refused even
if allow_public_targets is set, because a sealed lab must not reach the internet.
"""
from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from typing import List, Optional


# is_private in ipaddress is not usable here: it also calls 0.0.0.0/0 private on some Pythons.
_PRIVATE = [ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
    "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")]


def is_private_range(net) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in _PRIVATE)


@dataclass
class TargetCheck:
    ok: bool
    resolved_ip: Optional[str]
    reason: str = ""


class LabInventory:
    def __init__(self, scopes: List[str], egress_mode: str = "sealed",
                 allow_public: bool = False) -> None:
        self.networks = []
        for s in scopes:
            try:
                self.networks.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                continue
        self.egress_mode = egress_mode
        self.allow_public = allow_public

    def _resolve(self, target: str) -> Optional[str]:
        # Already an IP?
        try:
            ipaddress.ip_address(target)
            return target
        except ValueError:
            pass
        try:
            return socket.gethostbyname(target)
        except Exception:
            return None

    def _in_scope(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr in net for net in self.networks)

    def check_scope(self, target: str, allow_hosts: Optional[List[str]] = None,
                    allow_egress: bool = False) -> TargetCheck:
        """Validate a target that may be a single IP/host OR a CIDR range.

        For a CIDR, the whole network must be a subnet of a declared lab scope.
        """
        if target and "/" in target:
            try:
                net = ipaddress.ip_network(target, strict=False)
            except ValueError:
                return TargetCheck(False, None, f"invalid CIDR '{target}'")
            if any(net.version == scope.version and net.subnet_of(scope) for scope in self.networks):
                return TargetCheck(True, str(net), "range in lab scope")
            return TargetCheck(False, str(net),
                               f"range {net} is outside declared lab scopes "
                               f"{[str(n) for n in self.networks]}")
        return self.check(target, allow_hosts, allow_egress)

    def check(self, target: str, allow_hosts: Optional[List[str]] = None,
              allow_egress: bool = False) -> TargetCheck:
        if not target:
            return TargetCheck(False, None, "empty target")
        # Narrow egress exception: a generator may explicitly allow specific
        # external hosts (e.g. the crypto-mining canary) even in sealed mode,
        # without opening egress for anything else.
        if allow_hosts and target in allow_hosts:
            ip = self._resolve(target)
            if ip is None:
                return TargetCheck(False, None, f"could not resolve '{target}'")
            return TargetCheck(True, ip, "canary egress host (explicitly allowed)")
        ip = self._resolve(target)
        if ip is None:
            # Unresolvable hostnames are allowed only for generators that need a
            # category/domain (e.g. flightsim DGA) and never as a fire target here.
            return TargetCheck(False, None, f"could not resolve '{target}'")

        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return TargetCheck(False, ip, "invalid address")

        is_private = addr.is_private or addr.is_loopback or addr.is_link_local

        if self._in_scope(ip):
            return TargetCheck(True, ip, "in lab scope")

        if not is_private:
            # Per-scenario allow_egress overrides sealed mode for this one run.
            if allow_egress or (self.egress_mode != "sealed" and self.allow_public):
                return TargetCheck(True, ip, "public target permitted (controlled egress)")
            if self.egress_mode == "sealed":
                return TargetCheck(False, ip,
                                   "public target refused: egress mode is 'sealed' "
                                   "(enable this scenario's allow_egress to override)")
            return TargetCheck(False, ip,
                               "public target refused: set REDSIM_ALLOW_PUBLIC_TARGETS=1")

        return TargetCheck(False, ip,
                           f"{ip} is private but outside declared lab scopes {[str(n) for n in self.networks]}")
