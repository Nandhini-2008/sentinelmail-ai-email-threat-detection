from datetime import datetime, timedelta, timezone
import ipaddress
import httpx
from sqlalchemy.orm import Session

from app.config import settings
from app.models import GeoIPCache

GEOIP_DISCLAIMER = (
    "IP geolocation is approximate (based on ISP/registry routing data) and never "
    "reveals an exact physical location."
)


def classify_ip(ip_str: str) -> dict:
    """Validate and classify an IP address using Python's ipaddress library."""
    cleaned = ip_str.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return {
            "ip_address": cleaned,
            "is_valid": False,
            "ip_version": None,
            "is_public": False,
            "is_private": False,
            "is_reserved": False,
            "lookup_status": "invalid",
            "lookup_message": "Invalid IPv4 or IPv6 address format.",
        }

    is_private = bool(ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local)
    is_reserved = bool(ip_obj.is_reserved or ip_obj.is_multicast or ip_obj.is_unspecified)
    is_public = bool(ip_obj.is_global and not is_private and not is_reserved)

    return {
        "ip_address": str(ip_obj),
        "is_valid": True,
        "ip_version": ip_obj.version,
        "is_public": is_public,
        "is_private": is_private,
        "is_reserved": is_reserved,
    }


def _query_external_geoip(ip_addr: str) -> dict | None:
    timeout = settings.GEOIP_TIMEOUT_SECONDS
    headers = {"User-Agent": "SentinelMail-ThreatIntel/1.0"}

    # Provider 1: ipwho.is (HTTPS, no key required)
    try:
        with httpx.Client(timeout=timeout, headers=headers) as client:
            resp = client.get(f"https://ipwho.is/{ip_addr}")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("success") is True:
                    conn = data.get("connection") or {}
                    asn_val = conn.get("asn")
                    return {
                        "lookup_status": "resolved",
                        "country": data.get("country") or None,
                        "country_code": data.get("country_code") or None,
                        "region": data.get("region") or None,
                        "city": data.get("city") or None,
                        "latitude": float(data["latitude"]) if data.get("latitude") is not None else None,
                        "longitude": float(data["longitude"]) if data.get("longitude") is not None else None,
                        "isp": conn.get("isp") or conn.get("org") or None,
                        "asn": f"AS{asn_val}" if asn_val else None,
                        "lookup_message": "Resolved via GeoIP registry (approximate network location).",
                    }
    except Exception:
        pass

    # Provider 2: ip-api.com fallback
    try:
        with httpx.Client(timeout=timeout, headers=headers) as client:
            resp = client.get(
                f"http://ip-api.com/json/{ip_addr}",
                params={"fields": "status,message,country,countryCode,regionName,city,lat,lon,isp,as"},
            )
            if resp.status_code == 200:
                data = resp.json()
                if data.get("status") == "success":
                    return {
                        "lookup_status": "resolved",
                        "country": data.get("country") or None,
                        "country_code": data.get("countryCode") or None,
                        "region": data.get("regionName") or None,
                        "city": data.get("city") or None,
                        "latitude": float(data["lat"]) if data.get("lat") is not None else None,
                        "longitude": float(data["lon"]) if data.get("lon") is not None else None,
                        "isp": data.get("isp") or None,
                        "asn": data.get("as") or None,
                        "lookup_message": "Resolved via GeoIP registry (approximate network location).",
                    }
    except Exception:
        pass

    return None


def lookup_ip_geoip(ip_str: str, db: Session | None = None) -> dict:
    """Validate an IP, detect private/reserved ranges, and perform GeoIP lookup for public IPs."""
    info = classify_ip(ip_str)
    if not info["is_valid"]:
        return {
            **info,
            "country": None,
            "country_code": None,
            "region": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "isp": None,
            "asn": None,
            "disclaimer": GEOIP_DISCLAIMER,
        }

    ip_addr = info["ip_address"]
    if not info["is_public"]:
        status = "private_ip" if info["is_private"] else "reserved_ip"
        msg = (
            "Private / internal network IP — Location Not Available"
            if info["is_private"]
            else "Reserved / special-purpose IP — Location Not Available"
        )
        return {
            **info,
            "lookup_status": status,
            "country": None,
            "country_code": None,
            "region": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "isp": None,
            "asn": None,
            "lookup_message": msg,
            "disclaimer": GEOIP_DISCLAIMER,
        }

    # Check DB cache (valid for 7 days)
    if db is not None:
        cached = db.query(GeoIPCache).filter(GeoIPCache.ip_address == ip_addr).first()
        if cached and cached.lookup_status == "resolved":
            cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=7)
            if cached.updated_at >= cutoff:
                return {
                    **info,
                    "lookup_status": cached.lookup_status,
                    "country": cached.country,
                    "country_code": cached.country_code,
                    "region": cached.region,
                    "city": cached.city,
                    "latitude": cached.latitude,
                    "longitude": cached.longitude,
                    "isp": cached.isp,
                    "asn": cached.asn,
                    "lookup_message": cached.lookup_message,
                    "disclaimer": GEOIP_DISCLAIMER,
                }

    resolved = _query_external_geoip(ip_addr)
    if resolved is None:
        return {
            **info,
            "lookup_status": "unavailable",
            "country": None,
            "country_code": None,
            "region": None,
            "city": None,
            "latitude": None,
            "longitude": None,
            "isp": None,
            "asn": None,
            "lookup_message": "Location Not Available (GeoIP lookup unavailable or blocked)",
            "disclaimer": GEOIP_DISCLAIMER,
        }

    if db is not None:
        cache_row = db.query(GeoIPCache).filter(GeoIPCache.ip_address == ip_addr).first()
        if cache_row is None:
            cache_row = GeoIPCache(ip_address=ip_addr, **resolved)
            db.add(cache_row)
        else:
            for k, v in resolved.items():
                setattr(cache_row, k, v)
        db.commit()

    return {
        **info,
        **resolved,
        "disclaimer": GEOIP_DISCLAIMER,
    }
