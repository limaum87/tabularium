"""Issue #8 — Testar/Ativar WinRM validam a identidade da máquina.

Probes com SQLite em memória, sessão WinRM simulada e SMB simulado (nenhuma
máquina real é contatada).

Run in the PR backend container: python -m unittest discover -s tests -v
"""

import json
import sys
import time
import types
import unittest
from datetime import datetime
from unittest.mock import Mock, patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import hosts
from app.collector import winrm_collect as wc
from app.core.database import ActivityLog, Base, Host, Setting


class FakeResult:
    def __init__(self, stdout=""):
        self.std_out = stdout.encode("utf-8")
        self.std_err = b""
        self.status_code = 0


class FakeWinRMSession:
    """Sessão WinRM falsa: responde a leitura de identidade e o teste 'OK'."""

    def __init__(self, identity):
        self.identity = identity
        self.scripts = []

    def run_ps(self, script):
        self.scripts.append(script)
        if script == "Write-Output 'OK'":
            return FakeResult("OK")
        return FakeResult(json.dumps(self.identity))


class FakeSMBConn:
    """Conexão SMB falsa: imita os nomes que o servidor informa no NTLM."""

    def __init__(self, dns_name="", netbios_name="", login_error=None, delay=0.0):
        self.dns_name = dns_name
        self.netbios_name = netbios_name
        self.login_error = login_error
        self.delay = delay
        self.login_args = None
        self.closed = False

    def login(self, user, password, domain=""):
        if self.delay:
            time.sleep(self.delay)
        self.login_args = (user, password, domain)
        if self.login_error:
            raise self.login_error

    def getServerDNSHostName(self):
        return self.dns_name

    def getServerName(self):
        return self.netbios_name

    def close(self):
        self.closed = True


def fake_impacket():
    """Módulos falsos de impacket para o import-check das rotas."""
    pkg = types.ModuleType("impacket")
    smb = types.ModuleType("impacket.smbconnection")
    smb.SMBConnection = FakeSMBConn
    pkg.smbconnection = smb
    return patch.dict(sys.modules, {"impacket": pkg, "impacket.smbconnection": smb})


class WinRmActionsIdentityTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine, expire_on_commit=False)
        self.db = self.sessions()
        self.addCleanup(self.db.close)
        self.db.add(Setting(category="winrm", key="username", value="CORP\\probe-user"))
        self.db.add(Setting(category="winrm", key="password", value="probe-secret"))
        self.db.add(Setting(category="dns", key="search_domain", value="corp.local"))
        self.db.commit()

    def make_host(self, hostname="WIR-A", **kwargs):
        old_seen = datetime(2026, 1, 1, 12, 0, 0)
        host = Host(
            hostname=hostname, status="online", so_type="windows",
            last_seen=old_seen, is_legacy=False, **kwargs
        )
        self.db.add(host)
        self.db.commit()
        return host, old_seen

    def last_activity(self):
        self.db.expire_all()
        return self.db.query(ActivityLog).order_by(ActivityLog.id.desc()).first()

    # ---- POST /{id}/action/test-winrm ----

    def test_winrm_test_nao_confirma_identidade_divergente(self):
        host, old_seen = self.make_host("WIR-A")
        session = FakeWinRMSession(
            {"computer_name": "WIR-B", "dns_hostname": "WIR-B", "net_name": "WIR-B"}
        )
        with patch.object(wc, "_connect", return_value=session), \
                patch.object(wc, "resolve_ip", return_value="192.0.2.222"):
            res = hosts.action_test_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertFalse(res["identity_confirmed"])
        self.assertEqual(res["reason"], "identity_mismatch")
        self.assertIn("WIR-A", res["message"])
        self.assertIn("192.0.2.222", res["message"])
        self.assertIn("WIR-B", res["message"])
        # Só a leitura de identidade rodou; o 'OK' do teste não rodou
        self.assertEqual(session.scripts, [wc._ps_identity()])

        self.db.expire_all()
        host = self.db.get(Host, host.id)
        self.assertEqual(host.status, "online")
        self.assertEqual(host.so_type, "windows")
        self.assertEqual(host.last_seen, old_seen)

        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        self.assertEqual(log.status, "error")
        details = json.loads(log.details)
        self.assertEqual(details["reason"], "identity_mismatch")
        self.assertEqual(details["requested"], "WIR-A")
        self.assertEqual(details["resolved_ip"], "192.0.2.222")
        self.assertEqual(details["remote_name"], "WIR-B")
        self.assertEqual(details["action"], "test_winrm")

    def test_winrm_test_hostname_ip_nao_conecta(self):
        host, old_seen = self.make_host("192.168.0.50")
        session = FakeWinRMSession({"computer_name": "WIR-A"})
        with patch.object(wc, "_connect", return_value=session):
            res = hosts.action_test_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertEqual(res["reason"], "identity_ip")
        self.assertEqual(session.scripts, [])

        self.db.expire_all()
        host = self.db.get(Host, host.id)
        self.assertEqual(host.status, "online")
        self.assertEqual(host.last_seen, old_seen)

        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        self.assertEqual(json.loads(log.details)["reason"], "identity_ip")

    def test_winrm_test_identidade_confirmada_segue_como_antes(self):
        host, old_seen = self.make_host("WIR-A")
        session = FakeWinRMSession(
            {"computer_name": "WIR-A", "dns_hostname": "wir-a.corp.local", "net_name": "WIR-A"}
        )
        with patch.object(wc, "_connect", return_value=session):
            res = hosts.action_test_winrm(host.id, self.db)

        self.assertTrue(res["success"])
        self.assertIn("OK", res["message"])
        self.assertEqual(session.scripts, [wc._ps_identity(), "Write-Output 'OK'"])

        self.db.expire_all()
        host = self.db.get(Host, host.id)
        self.assertEqual(host.status, "online")
        self.assertEqual(host.so_type, "windows")
        self.assertGreater(host.last_seen, old_seen)

        log = self.last_activity()
        self.assertEqual(log.activity_type, "winrm_test")
        self.assertEqual(log.status, "success")

    # ---- POST /{id}/action/enable-winrm ----

    def test_enable_winrm_identidade_divergente_nao_executa_psexec(self):
        host, _ = self.make_host("WIR-A")
        error = wc.HostIdentityError(
            "Nome WIR-A resolve para IP 192.0.2.222, cuja máquina responde por SMB como "
            "WIR-B — registro DNS desatualizado. Operação abortada.",
            category="identity_mismatch", requested="WIR-A",
            resolved_ip="192.0.2.222", remote_name="WIR-B",
        )
        runner = Mock()
        with fake_impacket(), \
                patch.object(wc, "confirm_identity_smb", side_effect=error) as confirm, \
                patch("subprocess.run", runner):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertFalse(res["identity_confirmed"])
        self.assertEqual(res["reason"], "identity_mismatch")
        self.assertIn("nada foi executado", res["message"])
        self.assertIn("WIR-B", res["message"])
        runner.assert_not_called()
        self.assertEqual(confirm.call_args.args[:2], ("WIR-A.corp.local", "WIR-A"))

        self.db.expire_all()
        host = self.db.get(Host, host.id)
        self.assertEqual(host.status, "online")
        self.assertEqual(host.so_type, "windows")

        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        details = json.loads(log.details)
        self.assertEqual(details["action"], "enable_winrm")
        self.assertEqual(details["remote_name"], "WIR-B")

    def test_enable_winrm_hostname_ip_nao_executa_nada(self):
        host, _ = self.make_host("10.0.0.9")
        runner = Mock()
        with fake_impacket(), \
                patch.object(wc, "_smb_connection") as conn_factory, \
                patch("subprocess.run", runner):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertEqual(res["reason"], "identity_ip")
        conn_factory.assert_not_called()
        runner.assert_not_called()
        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        self.assertEqual(json.loads(log.details)["action"], "enable_winrm")

    def test_enable_winrm_sem_confirmacao_nao_executa_e_nao_vaza_senha(self):
        host, _ = self.make_host("WIR-A")
        error = wc.HostIdentityError(
            "Não foi possível confirmar a identidade de WIR-A via SMB (WIR-A.corp.local) — "
            "RuntimeError: auth failed for probe-secret. Operação abortada.",
            category="identity_unreadable", requested="WIR-A",
        )
        runner = Mock()
        with fake_impacket(), \
                patch.object(wc, "confirm_identity_smb", side_effect=error), \
                patch("subprocess.run", runner):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertEqual(res["reason"], "identity_unreadable")
        self.assertNotIn("probe-secret", res["message"])
        self.assertIn("***", res["message"])
        runner.assert_not_called()
        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        self.assertNotIn("probe-secret", log.message)

    # ---- confirm_identity_smb (canal SMB do impacket) ----

    def test_smb_confirma_nome_netbios_curto(self):
        conn = FakeSMBConn(dns_name="wir-a.corp.local", netbios_name="WIR-A")
        with patch.object(wc, "_smb_connection", return_value=conn):
            name = wc.confirm_identity_smb(
                "WIR-A.corp.local", "WIR-A", "probe-user", "probe-secret", "CORP",
            )
        self.assertEqual(name, "wir-a.corp.local")
        self.assertEqual(conn.login_args, ("probe-user", "probe-secret", "CORP"))
        self.assertTrue(conn.closed)

    def test_smb_nome_divergente_aborta_com_motivo(self):
        conn = FakeSMBConn(dns_name="WIR-B.corp.local", netbios_name="WIR-B")
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ip", return_value="192.0.2.222"):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        exc = ctx.exception
        self.assertEqual(exc.category, "identity_mismatch")
        self.assertEqual(exc.requested, "WIR-A")
        self.assertEqual(exc.resolved_ip, "192.0.2.222")
        self.assertEqual(exc.remote_name, "WIR-B.corp.local")
        self.assertIn("192.0.2.222", str(exc))

    def test_smb_erro_de_login_vira_identity_unreadable(self):
        conn = FakeSMBConn(login_error=RuntimeError("STATUS_LOGON_FAILURE"))
        with patch.object(wc, "_smb_connection", return_value=conn):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        self.assertTrue(conn.closed)

    def test_smb_sem_nome_do_servidor_aborta(self):
        conn = FakeSMBConn()
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ip", return_value=None):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_unreadable")

    def test_smb_hostname_ip_nao_conecta(self):
        with patch.object(wc, "_smb_connection") as conn_factory:
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("192.168.0.50", "192.168.0.50", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_ip")
        conn_factory.assert_not_called()

    def test_smb_lento_respeita_prazo(self):
        conn = FakeSMBConn(dns_name="WIR-A", netbios_name="WIR-A", delay=2.0)
        started = time.monotonic()
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ip", return_value=None):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p", timeout_sec=0.1)
        elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        self.assertIn("Prazo esgotado", str(ctx.exception))
        self.assertLess(elapsed, 1.5)


if __name__ == "__main__":
    unittest.main()
