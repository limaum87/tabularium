"""Busca de contas de computador no AD (issues #2, #7, #10).

Usada pela descoberta manual (backend/app/api/discovery.py) e pela descoberta
automática em background (backend/app/main.py) para que o mesmo filtro de
contas desativadas/obsoletas valha nos dois caminhos.
"""

from datetime import datetime

from app.core.ad_filter import (
    REASON_DISABLED,
    REASON_STALE,
    classify_account,
    parse_stale_days,
)

AD_DEFAULT_SEARCH_FILTER = "(objectClass=computer)"

# lastLogonTimeStamp e userAccountControl (issue #10) entram na consulta para
# o filtro de contas desativadas/obsoletas.
AD_SEARCH_ATTRIBUTES = [
    "cn",
    "dNSHostName",
    "name",
    "operatingSystem",
    "lastLogonTimeStamp",
    "userAccountControl",
]


def _attr_value(entry, name):
    """Valor de um atributo da Entry do ldap3, ou None se ausente/erro."""
    if not hasattr(entry, name):
        return None
    try:
        return getattr(entry, name).value
    except Exception:
        return None


def _first(value):
    if isinstance(value, (list, tuple)):
        return value[0] if value else None
    return value


def _entry_hostname(entry):
    dns = _first(_attr_value(entry, "dNSHostName"))
    if dns:
        return str(dns).split(".")[0]
    for attr in ("cn", "name"):
        value = _first(_attr_value(entry, attr))
        if value:
            return str(value)
    return ""


def search_ad_computers(conn, search_bases, search_filter, stale_days, now=None):
    """Consulta o AD e separa contas válidas das ignoradas.

    Devolve (hosts, skipped):
      hosts   — [{"hostname", "os", "dn"}], deduplicados por hostname;
      skipped — {"disabled": n, "stale": n,
                 "items": [{"hostname", "reason", "days_since_logon"}]}
    """
    stale_days = parse_stale_days(stale_days)
    now = now or datetime.utcnow()

    try:
        from ldap3 import SUBTREE
    except ImportError:  # pragma: no cover - callers já checam ldap3
        SUBTREE = "SUBTREE"

    raw = []
    for base in search_bases:
        try:
            conn.search(
                search_base=base,
                search_filter=search_filter,
                search_scope=SUBTREE,
                attributes=AD_SEARCH_ATTRIBUTES,
            )
            for entry in conn.entries:
                hostname = _entry_hostname(entry)
                if not hostname:
                    continue
                os_value = _first(_attr_value(entry, "operatingSystem")) or ""
                raw.append({
                    "hostname": hostname.upper(),
                    "os": os_value,
                    "dn": entry.entry_dn,
                    "uac": _attr_value(entry, "userAccountControl"),
                    "last_logon": _attr_value(entry, "lastLogonTimeStamp"),
                })
        except Exception:
            pass

    # Deduplica por hostname antes de classificar (mesma conta em bases
    # diferentes não pode contar duas vezes nem em hosts nem em ignoradas).
    seen = set()
    hosts = []
    skipped = {"disabled": 0, "stale": 0, "items": []}
    for item in raw:
        hostname = item["hostname"]
        if hostname in seen:
            continue
        seen.add(hostname)

        decision = classify_account(
            item["uac"], item["last_logon"], stale_days, now=now
        )
        if decision["ignore"]:
            reason = decision["reason"]
            if reason == REASON_STALE:
                skipped[REASON_STALE] += 1
            elif reason == REASON_DISABLED:
                skipped[REASON_DISABLED] += 1
            skipped["items"].append({
                "hostname": hostname,
                "reason": reason,
                "days_since_logon": decision["days_since_logon"],
            })
            continue

        hosts.append({
            "hostname": hostname,
            "os": item["os"],
            "dn": item["dn"],
        })

    return hosts, skipped
