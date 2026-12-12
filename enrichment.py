
"""
enrichment.py

Optional enrichment sources for the
AI-Based Phishing Website Detection System:

1. WHOIS - domain registration information.
2. DNS - domain DNS record resolution.

These sources provide additional context alongside the
machine learning prediction. They do not modify ML features.

Every function fails softly and returns an availability
status instead of breaking the complete scan.
"""

from datetime import datetime, timezone

try:
    import whois as whois_lib
except ImportError:
    whois_lib = None

try:
    import dns.resolver
except ImportError:
    dns = None


DNS_RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT"]


# ---------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------

def _first(value):
    """Return the first item when a WHOIS field contains a list."""
    if isinstance(value, list):
        return value[0] if value else None
    return value


def _to_naive(dt):
    """Convert timezone-aware datetime to UTC without timezone info."""
    if dt is None:
        return None

    if not isinstance(dt, datetime):
        return None

    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)

    return dt


# ---------------------------------------------------------------------
# WHOIS
# ---------------------------------------------------------------------

def get_whois_info(domain: str) -> dict:
    """
    Retrieve domain registration information.

    Returns registrar, registration dates, domain age,
    name servers, status, organization, and country.
    """

    if whois_lib is None:
        return {
            "available": False,
            "reason": "library_missing",
        }

    if not domain:
        return {
            "available": False,
            "reason": "no_domain",
        }

    try:
        w = whois_lib.whois(domain)

    except Exception as exc:
        return {
            "available": False,
            "reason": "lookup_failed",
            "detail": str(exc),
        }

    if not w or not (w.domain_name or w.creation_date):
        return {
            "available": False,
            "reason": "no_data",
        }

    creation = _to_naive(_first(w.creation_date))
    expiration = _to_naive(_first(w.expiration_date))
    updated = _to_naive(_first(w.updated_date))

    age_days = None

    if creation:
        try:
            age_days = (
                datetime.now(timezone.utc).replace(tzinfo=None)
                - creation
            ).days
        except (TypeError, ValueError, OverflowError):
            age_days = None

    name_servers = w.name_servers

    if isinstance(name_servers, (list, set)):
        name_servers = sorted({
            str(ns).lower() for ns in name_servers
        })
    elif name_servers:
        name_servers = [str(name_servers).lower()]
    else:
        name_servers = []

    status = w.status

    if isinstance(status, str):
        status = [status]
    elif not status:
        status = []

    return {
        "available": True,
        "registrar": w.registrar,
        "creation_date": creation.isoformat() if creation else None,
        "expiration_date": expiration.isoformat() if expiration else None,
        "updated_date": updated.isoformat() if updated else None,
        "domain_age_days": age_days,
        "name_servers": name_servers,
        "status": status,
        "org": getattr(w, "org", None),
        "country": getattr(w, "country", None),
    }


# ---------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------

def get_dns_info(domain: str) -> dict:
    """
    Resolve common DNS record types for a domain.

    Checks A, AAAA, MX, NS, and TXT records.
    """

    if dns is None:
        return {
            "available": False,
            "reason": "library_missing",
        }

    if not domain:
        return {
            "available": False,
            "reason": "no_domain",
        }

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 5

    except Exception as exc:
        return {
            "available": False,
            "reason": "resolver_error",
            "detail": str(exc),
        }

    records = {}
    resolved_any = False

    for record_type in DNS_RECORD_TYPES:
        try:
            answers = resolver.resolve(domain, record_type)

            values = [
                str(answer).rstrip(".")
                for answer in answers
            ]

            records[record_type] = values

            if values:
                resolved_any = True

        except Exception:
            records[record_type] = []

    return {
        "available": True,
        "resolves": resolved_any,
        "records": records,
    }
