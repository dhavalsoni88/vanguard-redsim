"""Generator adapters: thin wrappers that drive established, safe-by-design tools."""
from __future__ import annotations

from typing import Dict

from .base import Generator
from .ssh_bruteforce import SSHBruteforceGenerator
from .flightsim import FlightsimGenerator
from .pcap_replay import PcapReplayGenerator
from .pcap_reorigin import PcapReoriginGenerator
from .atomic import AtomicGenerator
from .nmap_scan import NmapGenerator
from .external_tool import ExternalToolGenerator
from .ndr_canary import NDRCanaryGenerator


def build_registry(settings, inventory) -> Dict[str, Generator]:
    return {
        "ssh_bruteforce": SSHBruteforceGenerator(settings, inventory),
        "flightsim": FlightsimGenerator(settings, inventory),
        "pcap_replay": PcapReplayGenerator(settings, inventory),
        "pcap_reorigin": PcapReoriginGenerator(settings, inventory),
        "atomic": AtomicGenerator(settings, inventory),
        "nmap": NmapGenerator(settings, inventory),
        "external_tool": ExternalToolGenerator(settings, inventory),
        "ndr_canary": NDRCanaryGenerator(settings, inventory),
    }
