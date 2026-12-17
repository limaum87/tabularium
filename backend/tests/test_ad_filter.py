"""Testes do filtro de contas do AD (issue #10).

Entradas sintéticas: nada aqui fala com um DC real. Rode no container do
backend: python -m unittest discover -s tests -v
"""

import sys
import types
import unittest
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import discovery
from app.core.ad_discovery import search_ad_computers
from app.core.ad_filter import (
    DEFAULT_STALE_DAYS,
    REASON_DISABLED,
    REASON_STALE,
    UAC_ACCOUNTDISABLE,
    classify_account,
    filetime_to_datetime,
    is_account_disabled,
    parse_stale_days,
    parse_stale_days_strict,
)
from app.core.database import ActivityLog, Base, Host, Setting


NOW = datetime(2026, 6, 15, 12, 0, 0)
FILETIME_EPOCH = datetime(1601, 1, 1)


def dt_to_filetime(dt):
    """Converte datetime UTC naive para FILETIME (100 ns desde 1601-01-01)."""
    delta = dt - FILETIME_EPOCH
    return (delta.days * 86400 + delta.seconds) * 10_000_000 + delta.microseconds * 10


class FakeAttr:
    def __init__(self, value):
        self.value = value


class FakeEntry:
    """Imita a Entry do ldap3: atributo ausente não existe via hasattr."""

    def __init__(self, dn, **attrs):
        self.entry_dn = dn
        for name, value in attrs.items():
            setattr(self, name, FakeAttr(value))


class FakeConn:
    def __init__(self, entries, fail_bases=()):
        self._entries = entries
        self._fail_bases = set(fail_bases)
        self.entries = []
        self.searches = []
        self.unbound = False

    def search(self, **kwargs):
        self.searches.append(kwargs)
        if kwargs["search_base"] in self._fail_bases:
            raise RuntimeError("synthetic search failure")
        self.entries = self._entries

    def unbind(self):
        self.unbound = True


class StaleDaysParsingTests(unittest.TestCase):
    def test_strict_accepts_integers_zero_or_positive(self):
        self.assertEqual(parse_stale_days_strict(0), 0)
        self.assertEqual(parse_stale_days_strict("0"), 0)
        self.assertEqual(parse_stale_days_strict(90), 90)
        self.assertEqual(parse_stale_days_strict(" 180 "), 180)

    def test_strict_rejects_invalid(self):
        for value in (None, "", "abc", "1.5", "90d", -1, "-5", True, False, "NaN"):
            with self.subTest(value=value):
                self.assertIsNone(parse_stale_days_strict(value))

    def test_read_defaults_to_90_and_preserves_zero(self):
        for value in (None, "", "abc", -1):
            with self.subTest(value=value):
                self.assertEqual(parse_stale_days(value), DEFAULT_STALE_DAYS)
        self.assertEqual(parse_stale_days(0), 0)
        self.assertEqual(parse_stale_days("0"), 0)
        self.assertEqual(parse_stale_days("30"), 30)


class UserAccountControlTests(unittest.TestCase):
    def test_disable_bit(self):
        self.assertTrue(is_account_disabled(UAC_ACCOUNTDISABLE))
        self.assertTrue(is_account_disabled(4098))  # WORKSTATION_TRUST_ACCOUNT | ACCOUNTDISABLE
        self.assertTrue(is_account_disabled("4098"))

    def test_no_disable_bit(self):
        for value in (4096, 4097, 512, "4096", 0, None, "", "junk"):
            with self.subTest(value=value):
                self.assertFalse(is_account_disabled(value))


class FiletimeTests(unittest.TestCase):
    def test_int_and_string(self):
        expected = datetime(2025, 1, 2, 3, 4, 5)
        filetime = dt_to_filetime(expected)
        self.assertEqual(filetime_to_datetime(filetime), expected)
        self.assertEqual(filetime_to_datetime(str(filetime)), expected)

    def test_recent_old_and_zero(self):
        recent = NOW - timedelta(days=5)
        old = NOW - timedelta(days=400)
        self.assertEqual(filetime_to_datetime(dt_to_filetime(recent)), recent)
        self.assertEqual(filetime_to_datetime(dt_to_filetime(old)), old)
        self.assertIsNone(filetime_to_datetime(0))
        self.assertIsNone(filetime_to_datetime("0"))

    def test_missing_or_unusable(self):
        for value in (None, "", "<never>", "never", "abc", True, False, [], {}):
            with self.subTest(value=value):
                self.assertIsNone(filetime_to_datetime(value))

    def test_datetime_input_from_ldap3(self):
        naive = datetime(2024, 3, 4, 5, 6, 7)
        self.assertEqual(filetime_to_datetime(naive), naive)
        aware = datetime(2024, 3, 4, 5, 6, 7, tzinfo=timezone(timedelta(hours=-3)))
        self.assertEqual(filetime_to_datetime(aware), datetime(2024, 3, 4, 8, 6, 7))

    def test_absurd_filetime_does_not_raise(self):
        self.assertIsNone(filetime_to_datetime(10**25))


class ClassifyAccountTests(unittest.TestCase):
    def classify(self, uac, last_logon, stale_days=90):
        return classify_account(uac, last_logon, stale_days, now=NOW)

    def test_disabled_account_is_ignored_even_without_logon_data(self):
        decision = self.classify(UAC_ACCOUNTDISABLE, None)
        self.assertTrue(decision["ignore"])
        self.assertEqual(decision["reason"], REASON_DISABLED)
        self.assertIsNone(decision["days_since_logon"])

    def test_disabled_account_is_ignored_with_limit_zero(self):
        decision = self.classify(4098, dt_to_filetime(NOW - timedelta(days=1)), 0)
        self.assertTrue(decision["ignore"])
        self.assertEqual(decision["reason"], REASON_DISABLED)

    def test_recent_logon_is_valid(self):
        decision = self.classify(4096, dt_to_filetime(NOW - timedelta(days=5)), 90)
        self.assertFalse(decision["ignore"])
        self.assertIsNone(decision["reason"])
        self.assertEqual(decision["days_since_logon"], 5)

    def test_old_logon_is_stale(self):
        decision = self.classify(4096, dt_to_filetime(NOW - timedelta(days=400)), 90)
        self.assertTrue(decision["ignore"])
        self.assertEqual(decision["reason"], REASON_STALE)
        self.assertEqual(decision["days_since_logon"], 400)

    def test_limit_boundary(self):
        at_limit = self.classify(4096, dt_to_filetime(NOW - timedelta(days=90)), 90)
        self.assertFalse(at_limit["ignore"])
        beyond = self.classify(4096, dt_to_filetime(NOW - timedelta(days=90, seconds=1)), 90)
        self.assertTrue(beyond["ignore"])
        self.assertEqual(beyond["reason"], REASON_STALE)

    def test_limit_zero_disables_date_filter(self):
        decision = self.classify(4096, dt_to_filetime(NOW - timedelta(days=4000)), 0)
        self.assertFalse(decision["ignore"])
        self.assertIsNone(decision["reason"])

    def test_missing_zero_or_never_logon_is_not_filtered_by_date(self):
        for value in (None, 0, "<never>"):
            with self.subTest(value=value):
                decision = self.classify(4096, value, 90)
                self.assertFalse(decision["ignore"])
                self.assertIsNone(decision["reason"])
                self.assertIsNone(decision["days_since_logon"])

    def test_missing_uac_is_not_treated_as_disabled(self):
        decision = self.classify(None, dt_to_filetime(NOW - timedelta(days=5)), 90)
        self.assertFalse(decision["ignore"])

    def test_future_logon_clock_skew_clamps_days_to_zero(self):
        decision = self.classify(4096, dt_to_filetime(NOW + timedelta(days=2)), 90)
        self.assertFalse(decision["ignore"])
        self.assertEqual(decision["days_since_logon"], 0)


class SearchAdComputersTests(unittest.TestCase):
    def build_entries(self):
        return [
            FakeEntry(
                "CN=PC-VALIDO,DC=empresa,DC=local",
                dNSHostName="pc-valido.empresa.local",
                operatingSystem="Windows 11",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(NOW - timedelta(days=3)),
            ),
            FakeEntry(
                "CN=PC-DESATIVADO,DC=empresa,DC=local",
                dNSHostName="pc-desativado.empresa.local",
                operatingSystem="Windows 10",
                userAccountControl=4098,
                lastLogonTimeStamp=dt_to_filetime(NOW - timedelta(days=1)),
            ),
            FakeEntry(
                "CN=PC-OBSOLETO,DC=empresa,DC=local",
                dNSHostName="pc-obsoleto.empresa.local",
                operatingSystem="Windows 7",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(NOW - timedelta(days=500)),
            ),
            FakeEntry(
                "CN=PC-SEM-LOGON,DC=empresa,DC=local",
                cn="PC-SEM-LOGON",
                userAccountControl=4096,
            ),
            FakeEntry(
                "CN=PC-SEM-UAC,DC=empresa,DC=local",
                cn="PC-SEM-UAC",
                lastLogonTimeStamp=dt_to_filetime(NOW - timedelta(days=1)),
            ),
            # duplicata da conta válida (mesmo hostname em outra base)
            FakeEntry(
                "CN=PC-VALIDO,OU=Filial,DC=empresa,DC=local",
                dNSHostName="pc-valido.empresa.local",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(NOW - timedelta(days=3)),
            ),
        ]

    def test_default_filter_counts_ignored_and_keeps_valid(self):
        conn = FakeConn(self.build_entries())
        hosts, skipped = search_ad_computers(
            conn, ["DC=empresa,DC=local"], "(objectClass=computer)", 90, now=NOW
        )
        self.assertEqual(
            [h["hostname"] for h in hosts],
            ["PC-VALIDO", "PC-SEM-LOGON", "PC-SEM-UAC"],
        )
        self.assertEqual(skipped["disabled"], 1)
        self.assertEqual(skipped["stale"], 1)
        self.assertEqual(len(skipped["items"]), 2)
        by_host = {i["hostname"]: i for i in skipped["items"]}
        self.assertEqual(by_host["PC-DESATIVADO"]["reason"], REASON_DISABLED)
        self.assertEqual(by_host["PC-OBSOLETO"]["reason"], REASON_STALE)
        self.assertEqual(by_host["PC-OBSOLETO"]["days_since_logon"], 500)

        # a consulta passa a pedir os dois atributos novos
        self.assertIn("userAccountControl", conn.searches[0]["attributes"])
        self.assertIn("lastLogonTimeStamp", conn.searches[0]["attributes"])

    def test_limit_zero_only_ignores_disabled(self):
        conn = FakeConn(self.build_entries())
        hosts, skipped = search_ad_computers(
            conn, ["DC=empresa,DC=local"], "(objectClass=computer)", 0, now=NOW
        )
        self.assertIn("PC-OBSOLETO", [h["hostname"] for h in hosts])
        self.assertEqual(skipped["disabled"], 1)
        self.assertEqual(skipped["stale"], 0)

    def test_search_failure_in_one_base_keeps_the_other(self):
        conn = FakeConn(self.build_entries(), fail_bases={"OU=Quebrada,DC=empresa,DC=local"})
        hosts, skipped = search_ad_computers(
            conn,
            ["OU=Quebrada,DC=empresa,DC=local", "DC=empresa,DC=local"],
            "(objectClass=computer)",
            90,
            now=NOW,
        )
        self.assertEqual(len(conn.searches), 2)
        self.assertEqual(len(hosts) + len(skipped["items"]), 5)


class DiscoveryRouteTests(unittest.TestCase):
    """Prova que a rota manual aplica o filtro e devolve as contagens."""

    def setUp(self):
        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        db = sessions()
        self.addCleanup(db.close)
        self.db = db

    def seed_settings(self, stale_days=None):
        for key, value in (
            ("server", "ldap://dc01.empresa.local"),
            ("bind_dn", "CN=tabularium,DC=empresa,DC=local"),
            ("password", "probe-secret"),
            ("base_dn", "DC=empresa,DC=local"),
        ):
            self.db.add(Setting(category="ad", key=key, value=value))
        if stale_days is not None:
            self.db.add(Setting(category="ad", key="stale_days", value=str(stale_days)))
        self.db.commit()

    def run_route(self, entries, stale_days=None):
        self.seed_settings(stale_days)
        conn = FakeConn(entries)
        ldap3_stub = types.ModuleType("ldap3")
        ldap3_stub.ALL = object()
        ldap3_stub.SUBTREE = "SUBTREE"
        ldap3_stub.Server = lambda *a, **kw: object()
        ldap3_stub.Connection = lambda *a, **kw: conn
        with patch.dict(sys.modules, {"ldap3": ldap3_stub}):
            response = discovery.run_discovery(db=self.db, _={"role": "admin"})
        return response, conn

    def test_route_returns_skipped_counts_and_ignores_disabled_account(self):
        entries = [
            FakeEntry(
                "CN=PC-NOVO,DC=empresa,DC=local",
                dNSHostName="pc-novo.empresa.local",
                operatingSystem="Windows 11",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=1)),
            ),
            FakeEntry(
                "CN=PC-DESATIVADO,DC=empresa,DC=local",
                dNSHostName="pc-desativado.empresa.local",
                operatingSystem="Windows 10",
                userAccountControl=4098,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=1)),
            ),
            FakeEntry(
                "CN=PC-OBSOLETO,DC=empresa,DC=local",
                dNSHostName="pc-obsoleto.empresa.local",
                operatingSystem="Windows 7",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=500)),
            ),
        ]
        response, conn = self.run_route(entries)
        self.assertTrue(conn.unbound)
        self.assertEqual([h["hostname"] for h in response["hosts"]], ["PC-NOVO"])
        self.assertEqual(response["skipped_count"], 2)
        self.assertEqual(response["skipped_disabled"], 1)
        self.assertEqual(response["skipped_stale"], 1)
        self.assertEqual(response["stale_days"], DEFAULT_STALE_DAYS)
        reasons = {i["hostname"]: i["reason"] for i in response["skipped"]}
        self.assertEqual(reasons, {"PC-DESATIVADO": REASON_DISABLED, "PC-OBSOLETO": REASON_STALE})

        activity = self.db.query(ActivityLog).order_by(ActivityLog.id.desc()).first()
        self.assertIn("2 ignorada(s)", activity.message)

    def test_stale_account_does_not_touch_existing_host(self):
        existing = Host(hostname="PC-OBSOLETO", status="online", so_type="windows", is_legacy=False)
        self.db.add(existing)
        self.db.commit()
        entries = [
            FakeEntry(
                "CN=PC-OBSOLETO,DC=empresa,DC=local",
                dNSHostName="pc-obsoleto.empresa.local",
                operatingSystem="Windows 7",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=500)),
            ),
        ]
        response, _ = self.run_route(entries, stale_days=90)
        self.assertEqual(response["hosts"], [])
        self.assertEqual(response["skipped_stale"], 1)
        self.db.expire_all()
        host = self.db.query(Host).filter(Host.hostname == "PC-OBSOLETO").one()
        self.assertEqual(host.status, "online")
        self.assertFalse(host.is_legacy)

    def test_limit_zero_creates_host_for_old_logon(self):
        entries = [
            FakeEntry(
                "CN=PC-ANTIGO,DC=empresa,DC=local",
                dNSHostName="pc-antigo.empresa.local",
                operatingSystem="Windows 7",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=500)),
            ),
        ]
        response, _ = self.run_route(entries, stale_days=0)
        self.assertEqual([h["hostname"] for h in response["hosts"]], ["PC-ANTIGO"])
        self.assertEqual(response["hosts"][0]["status"], "new")
        self.assertEqual(response["stale_days"], 0)
        self.assertEqual(response["skipped_count"], 0)

    def test_unconfigured_ad_still_fails_gracefully(self):
        with self.assertRaises(Exception) as ctx:
            discovery.run_discovery(db=self.db, _={"role": "admin"})
        self.assertEqual(getattr(ctx.exception, "status_code", None), 400)
        self.assertIn("Configure o AD", getattr(ctx.exception, "detail", ""))


class AutoDiscoveryTests(unittest.TestCase):
    """Prova que a descoberta agendada (main.py) passa pelo mesmo filtro."""

    def test_auto_discovery_applies_same_filter(self):
        import app.main as main

        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)

        seed = sessions()
        self.addCleanup(seed.close)
        for key, value in (
            ("server", "ldap://dc01.empresa.local"),
            ("bind_dn", "CN=tabularium,DC=empresa,DC=local"),
            ("password", "probe-secret"),
            ("base_dn", "DC=empresa,DC=local"),
            ("auto_import", "true"),
            ("stale_days", "90"),
        ):
            seed.add(Setting(category="ad", key=key, value=value))
        seed.add(Host(hostname="PC-DESATIVADO", status="online", so_type="windows", is_legacy=False))
        seed.commit()

        entries = [
            FakeEntry(
                "CN=PC-NOVO,DC=empresa,DC=local",
                dNSHostName="pc-novo.empresa.local",
                operatingSystem="Windows 11",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=1)),
            ),
            FakeEntry(
                "CN=PC-DESATIVADO,DC=empresa,DC=local",
                dNSHostName="pc-desativado.empresa.local",
                operatingSystem="Windows 10",
                userAccountControl=4098,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=1)),
            ),
            FakeEntry(
                "CN=PC-OBSOLETO,DC=empresa,DC=local",
                dNSHostName="pc-obsoleto.empresa.local",
                operatingSystem="Windows 7",
                userAccountControl=4096,
                lastLogonTimeStamp=dt_to_filetime(datetime.utcnow() - timedelta(days=500)),
            ),
        ]
        conn = FakeConn(entries)
        ldap3_stub = types.ModuleType("ldap3")
        ldap3_stub.ALL = object()
        ldap3_stub.SUBTREE = "SUBTREE"
        ldap3_stub.Server = lambda *a, **kw: object()
        ldap3_stub.Connection = lambda *a, **kw: conn

        with ExitStack() as stack:
            stack.enter_context(patch.dict(sys.modules, {"ldap3": ldap3_stub}))
            stack.enter_context(patch.object(main, "SessionLocal", sessions))
            main._run_auto_ad_discovery()

        check = sessions()
        self.addCleanup(check.close)
        self.assertEqual(
            sorted(h.hostname for h in check.query(Host).all()),
            ["PC-DESATIVADO", "PC-NOVO"],
        )
        # host pré-existente não é alterado pelo filtro
        existing = check.query(Host).filter(Host.hostname == "PC-DESATIVADO").one()
        self.assertEqual(existing.status, "online")
        self.assertFalse(existing.is_legacy)
        self.assertTrue(conn.unbound)

        activity = check.query(ActivityLog).order_by(ActivityLog.id.desc()).first()
        self.assertIn("2 ignorada(s)", activity.message)
        self.assertIn("1 desativada(s)", activity.message)
        self.assertIn("1 sem logon há mais de 90 dias", activity.message)


if __name__ == "__main__":
    unittest.main()
