"""
NDR detection collector.

Pulls detections from the NDR API within a scenario's time window and
normalizes them to the harness Detection model. Supports both the v2 token auth
(Authorization: Token <key>) and v3 OAuth2 client-credentials flow. A mock mode
(NDR_MOCK=1) returns canned detections so the full fire->collect->score loop
can be exercised with no appliance.

Only standard detection-read endpoints are used; this is a read-only consumer of
the customer's own NDR brain.
"""
from __future__ import annotations

import time
from typing import Dict, List, Optional

from ..models import Detection

try:
    import httpx
    _HTTPX = True
except Exception:  # pragma: no cover
    _HTTPX = False


# --- canned detections for mock mode, keyed loosely by detection type ---
_MOCK_LIBRARY = {
    "Brute-Force": {"category": "lateral", "threat": 55, "certainty": 60},
    "Cryptocurrency Mining": {"category": "command_control", "threat": 70, "certainty": 80},
    "Hidden Tunnel": {"category": "command_control", "threat": 65, "certainty": 70},
    "External Remote Access": {"category": "command_control", "threat": 60, "certainty": 65},
    "Data Smuggler": {"category": "exfiltration", "threat": 75, "certainty": 70},
    "Smash and Grab": {"category": "exfiltration", "threat": 80, "certainty": 75},
    "Hidden DNS Tunnel": {"category": "exfiltration", "threat": 60, "certainty": 68},
    "Kerberoasting": {"category": "lateral", "threat": 70, "certainty": 72},
    "Suspicious LDAP Query": {"category": "reconnaissance", "threat": 45, "certainty": 55},
}


class NDRCollector:
    def __init__(self, settings) -> None:
        self.s = settings
        self.last_error = ""  # why the latest collect() could not ask the sensor

    # ---------- public ----------
    def configured(self) -> bool:
        return self.s.ndr_configured

    def collect(self, src_ip: str, dst_ip: str, window_start: float,
                window_end: float, expected: Optional[List[str]] = None) -> List[Detection]:
        """Return detections touching dst_ip (and/or src_ip) in the window."""
        self.last_error = ""
        if self.s.ndr_mock:
            return self._mock(src_ip, dst_ip, window_start, expected or [])
        if not self.s.ndr_configured:
            return []
        if not _HTTPX:  # pragma: no cover
            return []
        try:
            return self._collect_live(src_ip, dst_ip, window_start, window_end)
        except Exception as e:
            self.last_error = str(e) or type(e).__name__
            print(f"[ndr] collection error: {e}")
            return []

    # ---------- mock ----------
    def _mock(self, src_ip: str, dst_ip: str, window_start: float,
              expected: List[str]) -> List[Detection]:
        out: List[Detection] = []
        for i, name in enumerate(expected):
            meta = None
            for k, v in _MOCK_LIBRARY.items():
                if k.lower() in name.lower() or name.lower() in k.lower():
                    meta = (k, v)
                    break
            if meta is None:
                meta = (name, {"category": "unknown", "threat": 50, "certainty": 50})
            k, v = meta
            out.append(Detection(
                detection_id=f"mock-{int(window_start)}-{i}",
                detection_type=k,
                category=v["category"],
                src_ip=dst_ip or src_ip,   # the attacking host becomes the "src" in NDR
                dst_ips=[dst_ip] if dst_ip else [],
                first_timestamp=window_start + 12 + i * 3,  # ~12s detection latency
                threat=v["threat"],
                certainty=v["certainty"],
                url="(mock)",
            ))
        return out

    # ---------- live ----------
    def _headers(self, client: "httpx.Client") -> Dict[str, str]:
        if self.s.ndr_api_version == "v2" and self.s.ndr_token:
            return {"Authorization": f"Token {self.s.ndr_token}"}
        if self.s.ndr_token:  # v3 personal access token
            return {"Authorization": f"Bearer {self.s.ndr_token}"}
        # v3 OAuth2 client-credentials
        token = self._oauth_token(client)
        return {"Authorization": f"Bearer {token}"}

    def _oauth_token(self, client: "httpx.Client") -> str:
        url = self.s.ndr_base_url.rstrip("/") + "/oauth2/token"
        resp = client.post(
            url,
            data={"grant_type": "client_credentials"},
            auth=(self.s.ndr_client_id, self.s.ndr_client_secret),
        )
        resp.raise_for_status()
        return resp.json()["access_token"]

    def _collect_live(self, src_ip: str, dst_ip: str,
                      window_start: float, window_end: float) -> List[Detection]:
        base = self.s.ndr_base_url.rstrip("/")
        path = "/api/v3/detections" if self.s.ndr_api_version == "v3" else "/api/v2.5/detections"
        with httpx.Client(timeout=30, verify=self.s.ndr_verify_tls) as client:
            headers = self._headers(client)
            params = {
                "state": "active",
                "ordering": "-last_timestamp",
                "page_size": 200,
            }
            # NDR supports src_ip filtering; the attacking host is our fire source.
            if dst_ip:
                params["src_ip"] = dst_ip
            resp = client.get(base + path, headers=headers, params=params)
            resp.raise_for_status()
            data = resp.json()
        results = data.get("results", data if isinstance(data, list) else [])
        return self._normalize(results, window_start, window_end)

    def _normalize(self, results: List[dict], window_start: float,
                   window_end: float) -> List[Detection]:
        out: List[Detection] = []
        for r in results:
            ts = self._parse_ts(r.get("first_timestamp") or r.get("last_timestamp"))
            if ts is not None and not (window_start - 60 <= ts <= window_end + 300):
                continue
            dst_ips = []
            for d in (r.get("summary", {}) or {}).get("dst_ips", []) or r.get("dst_ips", []) or []:
                dst_ips.append(str(d))
            out.append(Detection(
                detection_id=str(r.get("id", "")),
                detection_type=str(r.get("detection_type") or r.get("type") or ""),
                category=str(r.get("category") or ""),
                src_ip=str(r.get("src_ip") or (r.get("src_host", {}) or {}).get("ip", "")),
                dst_ips=dst_ips,
                first_timestamp=ts or window_start,
                threat=r.get("threat"),
                certainty=r.get("certainty"),
                url=str(r.get("url") or ""),
            ))
        return out

    @staticmethod
    def _parse_ts(value) -> Optional[float]:
        if value is None:
            return None
        if isinstance(value, (int, float)):
            return float(value)
        for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                return time.mktime(time.strptime(str(value), fmt))
            except Exception:
                continue
        return None
