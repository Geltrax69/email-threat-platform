"""Geolocation of sender IPs from Received headers.

Rules:
- Private / reserved / documentation IPs are never 'located' — they are
  labelled as such, so a test-net IP in a sample never becomes a fake
  country on a map.
- A small offline database covers only well-known public DNS resolvers.
  Everything else is 'unknown' unless online lookup is explicitly enabled.
- Online lookup (optional, server only) uses ip-api.com with a short
  timeout and is cached per IP. It is never used in tests.
"""
from __future__ import annotations

import ipaddress
import json
import urllib.request

OFFLINE_DB = {
    "8.8.8.8": {"country": "United States", "region": "California", "city": "Mountain View", "lat": 37.4056, "lon": -122.0775, "isp": "Google LLC", "source": "offline-db"},
    "8.8.4.4": {"country": "United States", "region": "California", "city": "Mountain View", "lat": 37.4056, "lon": -122.0775, "isp": "Google LLC", "source": "offline-db"},
    "1.1.1.1": {"country": "United States", "region": "California", "city": "Los Angeles", "lat": 34.0522, "lon": -118.2437, "isp": "Cloudflare, Inc.", "source": "offline-db"},
    "1.0.0.1": {"country": "United States", "region": "California", "city": "Los Angeles", "lat": 34.0522, "lon": -118.2437, "isp": "Cloudflare, Inc.", "source": "offline-db"},
}


class GeoLocator:
    def __init__(self, allow_online: bool = False):
        self.allow_online = allow_online
        self._cache: dict[str, dict] = {}

    def lookup(self, ip: str) -> dict:
        if not ip:
            return {"ip": ip, "country": None, "note": "No IP in this hop.", "source": "none"}
        if ip in self._cache:
            return self._cache[ip]
        result = self._lookup_uncached(ip)
        self._cache[ip] = result
        return result

    def _lookup_uncached(self, ip: str) -> dict:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return {"ip": ip, "country": None, "note": "Not a valid IP address.", "source": "none"}
        if addr.is_private or addr.is_reserved or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return {"ip": ip, "country": None, "note": "Private/reserved IP — not geolocatable (internal hop).", "source": "reserved"}
        if ip in OFFLINE_DB:
            return {"ip": ip, **OFFLINE_DB[ip]}
        if not self.allow_online:
            return {"ip": ip, "country": None, "note": "Unknown (offline mode — enable online lookup on the server to query ip-api.com).", "source": "offline-unknown"}
        try:
            req = urllib.request.Request(
                f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,lat,lon,isp,proxy,hosting",
                headers={"User-Agent": "email-threat-platform/1.0"},
            )
            with urllib.request.urlopen(req, timeout=4) as resp:
                data = json.loads(resp.read().decode())
            if data.get("status") != "success":
                return {"ip": ip, "country": None, "note": "Geolocation provider returned no result.", "source": "ip-api"}
            return {"ip": ip, "country": data.get("country"), "region": data.get("regionName"),
                    "city": data.get("city"), "lat": data.get("lat"), "lon": data.get("lon"),
                    "isp": data.get("isp"), "proxy": data.get("proxy"), "hosting": data.get("hosting"),
                    "source": "ip-api"}
        except Exception as e:
            return {"ip": ip, "country": None, "note": f"Online lookup failed: {type(e).__name__}.", "source": "ip-api-error"}

    def locate_hops(self, hops: list[dict]) -> list[dict]:
        """Geolocate each Received hop, deduplicating by IP, in order."""
        out, seen = [], set()
        for hop in hops:
            ip = hop.get("ip", "")
            if not ip or ip in seen:
                continue
            seen.add(ip)
            geo = self.lookup(ip)
            out.append({**hop, "geo": geo})
        return out
