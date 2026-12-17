"""Issue #8 — Testar/Ativar WinRM validam a identidade da máquina.

Probes com SQLite em memória, sessão WinRM simulada, SMB simulado e
subprocesso mockado (nenhuma máquina real é contatada).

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
from app.core.database import ACTIVITY_TYPES, ActivityLog, Base, Host, Setting
import app.main as main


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

    def test_winrm_test_degrada_atividade_se_enum_nao_aceitar_o_tipo(self):
        """Schema divergente (sem o valor no ENUM): a resposta de identidade não
        se perde — a atividade cai no tipo do WinRM com o motivo em details."""
        host, old_seen = self.make_host("WIR-A")
        session = FakeWinRMSession({"computer_name": "WIR-B", "dns_hostname": "WIR-B"})
        with patch.object(wc, "_connect", return_value=session), \
                patch.object(wc, "resolve_ip", return_value="192.0.2.222"), \
                patch.object(hosts, "_activity_type_supported", return_value=False):
            res = hosts.action_test_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertEqual(res["reason"], "identity_mismatch")
        self.assertIn("WIR-B", res["message"])
        log = self.last_activity()
        self.assertEqual(log.activity_type, "winrm_test")
        details = json.loads(log.details)
        self.assertTrue(details["identity_not_confirmed"])
        self.assertEqual(details["remote_name"], "WIR-B")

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
                patch.object(wc, "resolve_ips") as resolve, \
                patch("subprocess.run", runner):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        self.assertEqual(res["reason"], "identity_ip")
        conn_factory.assert_not_called()
        resolve.assert_not_called()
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
        self.assertNotIn("probe-secret", json.dumps(res))
        self.assertIn("***", res["message"])
        runner.assert_not_called()
        log = self.last_activity()
        self.assertEqual(log.activity_type, "identity_not_confirmed")
        self.assertNotIn("probe-secret", log.message)

    def test_enable_winrm_confirmado_aponta_executor_para_o_ip_validado(self):
        """Caminho confirmado: o console script do impacket recebe -target-ip com
        o IP da conexão SMB validada, e nada da senha aparece na resposta."""
        host, _ = self.make_host("WIR-A")
        runner = Mock()
        runner.return_value = Mock(returncode=0, stdout="[+] Done", stderr="")
        with fake_impacket(), \
                patch.object(wc, "confirm_identity_smb", return_value=("WIR-A", "192.0.2.123")) as confirm, \
                patch("subprocess.run", runner), \
                patch("shutil.which", side_effect=lambda n: "/opt/impacket/psexec.py" if n == "psexec.py" else None):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertTrue(res["success"])
        self.assertEqual(confirm.call_count, 1)
        cmd = runner.call_args.args[0]
        self.assertEqual(cmd[0], "/opt/impacket/psexec.py")
        self.assertEqual(cmd[1:3], ["-target-ip", "192.0.2.123"])
        # credencial segue no alvo (nome), para o SPN/NTLM
        self.assertIn("@WIR-A.corp.local", cmd[3])
        self.assertEqual(cmd[4], runner.call_args.args[0][4])
        # nada de senha/credencial no corpo da resposta
        body = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("probe-secret", body)
        self.assertNotIn("probe-user:probe-secret", body)
        self.assertIn("192.0.2.123", json.dumps(res["debug"], ensure_ascii=False))

    def test_enable_winrm_falha_do_executor_tambem_nao_vaza_senha(self):
        host, _ = self.make_host("WIR-A")
        runner = Mock()
        runner.return_value = Mock(
            returncode=1,
            stdout="[-] SMB SessionError for probe-user:probe-secret@WIR-A.corp.local",
            stderr="Traceback ... CORP/probe-user:probe-secret@WIR-A.corp.local",
        )
        with fake_impacket(), \
                patch.object(wc, "confirm_identity_smb", return_value=("WIR-A", "192.0.2.123")), \
                patch("subprocess.run", runner), \
                patch("shutil.which", side_effect=lambda n: "/opt/impacket/psexec.py" if n == "psexec.py" else None):
            res = hosts.action_enable_winrm(host.id, self.db)

        self.assertFalse(res["success"])
        body = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("probe-secret", body)
        self.assertIn("***", res["message"])

    # ---- confirm_identity_smb (canal SMB do impacket) ----

    def test_smb_confirma_nome_e_devolve_o_ip_conectado(self):
        conn = FakeSMBConn(dns_name="wir-a.corp.local", netbios_name="WIR-A")
        with patch.object(wc, "_smb_connection", return_value=conn) as factory, \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.123"]):
            name, ip = wc.confirm_identity_smb(
                "WIR-A.corp.local", "WIR-A", "probe-user", "probe-secret", "CORP",
            )
        self.assertEqual((name, ip), ("wir-a.corp.local", "192.0.2.123"))
        factory.assert_called_once_with("WIR-A.corp.local", "192.0.2.123", 6)
        self.assertEqual(conn.login_args, ("probe-user", "probe-secret", "CORP"))
        self.assertTrue(conn.closed)

    def test_smb_usa_o_candidato_que_respondeu_como_a_maquina_certa(self):
        """DNS com dois endereços: o primeiro não responde SMB, o segundo confirma.
        A execução tem de ser fixada no IP que confirmou."""
        good = FakeSMBConn(dns_name="wir-a.corp.local", netbios_name="WIR-A")

        def factory(target, ip, timeout_sec):
            if ip == "192.0.2.111":
                raise OSError("Connection refused")
            return good

        with patch.object(wc, "_smb_connection", side_effect=factory) as conn_factory, \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.111", "192.0.2.123"]) as resolve:
            name, ip = wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")

        self.assertEqual((name, ip), ("wir-a.corp.local", "192.0.2.123"))
        self.assertEqual(conn_factory.call_count, 2)
        self.assertEqual(resolve.call_count, 1)  # uma única resolução DNS

    def test_smb_nome_divergente_aborta_com_motivo(self):
        conn = FakeSMBConn(dns_name="WIR-B.corp.local", netbios_name="WIR-B")
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.222"]):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        exc = ctx.exception
        self.assertEqual(exc.category, "identity_mismatch")
        self.assertEqual(exc.requested, "WIR-A")
        self.assertEqual(exc.resolved_ip, "192.0.2.222")
        self.assertEqual(exc.remote_name, "WIR-B.corp.local")
        self.assertIn("192.0.2.222", str(exc))

    def test_smb_dns_sem_candidatos_aborta(self):
        with patch.object(wc, "resolve_ips", return_value=[]), \
                patch.object(wc, "_smb_connection") as conn_factory:
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        conn_factory.assert_not_called()

    def test_smb_erro_de_login_vira_identity_unreadable(self):
        conn = FakeSMBConn(login_error=RuntimeError("STATUS_LOGON_FAILURE"))
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.123"]):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        self.assertIn("STATUS_LOGON_FAILURE", str(ctx.exception))
        self.assertTrue(conn.closed)

    def test_smb_sem_nome_do_servidor_aborta(self):
        conn = FakeSMBConn()
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.123"]):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_unreadable")

    def test_smb_hostname_ip_nao_conecta(self):
        with patch.object(wc, "_smb_connection") as conn_factory, \
                patch.object(wc, "resolve_ips") as resolve:
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("192.168.0.50", "192.168.0.50", "u", "p")
        self.assertEqual(ctx.exception.category, "identity_ip")
        conn_factory.assert_not_called()
        resolve.assert_not_called()

    def test_smb_lento_respeita_prazo(self):
        conn = FakeSMBConn(dns_name="WIR-A", netbios_name="WIR-A", delay=2.0)
        started = time.monotonic()
        with patch.object(wc, "_smb_connection", return_value=conn), \
                patch.object(wc, "resolve_ips", return_value=["192.0.2.123"]):
            with self.assertRaises(wc.HostIdentityError) as ctx:
                wc.confirm_identity_smb("WIR-A.corp.local", "WIR-A", "u", "p", timeout_sec=0.1)
        elapsed = time.monotonic() - started
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        self.assertIn("Prazo esgotado", str(ctx.exception))
        self.assertLess(elapsed, 1.5)


class FakeEnumType:
    def __init__(self, enums):
        self.enums = enums


def enum_column(enums, nullable=False, default=None):
    return {"name": "activity_type", "type": FakeEnumType(enums),
            "nullable": nullable, "default": default}


class EnumMigrationTests(unittest.TestCase):
    """Issue #8 — acrescentar o valor ao ENUM preservando lista e ordem atuais."""

    CANONICAL = list(ACTIVITY_TYPES[:-1])  # sem identity_not_confirmed

    def test_esquema_canonico_acrescenta_no_fim(self):
        ddl = main._enum_add_value_ddl("activity_log", "activity_type",
                                       enum_column(self.CANONICAL), "identity_not_confirmed")
        expected = ", ".join(f"'{v}'" for v in self.CANONICAL + ["identity_not_confirmed"])
        self.assertEqual(
            ddl,
            f"ALTER TABLE activity_log MODIFY COLUMN activity_type ENUM({expected}) NOT NULL",
        )

    def test_valor_desconhecido_e_preservado_na_ordem(self):
        enums = ["manual_collect", "legacy_extra", "winrm_test"]  # ordem diferente da canônica
        ddl = main._enum_add_value_ddl("activity_log", "activity_type",
                                       enum_column(enums), "identity_not_confirmed")
        self.assertEqual(
            ddl,
            "ALTER TABLE activity_log MODIFY COLUMN activity_type ENUM("
            "'manual_collect', 'legacy_extra', 'winrm_test', 'identity_not_confirmed') NOT NULL",
        )

    def test_segundo_startup_nao_gera_ddl(self):
        ddl = main._enum_add_value_ddl(
            "activity_log", "activity_type",
            enum_column(self.CANONICAL + ["identity_not_confirmed"]), "identity_not_confirmed")
        self.assertIsNone(ddl)

    def test_valor_ja_existente_em_outra_ordem_nao_reordena(self):
        ddl = main._enum_add_value_ddl(
            "activity_log", "activity_type",
            enum_column(["identity_not_confirmed", "winrm_test"]), "identity_not_confirmed")
        self.assertIsNone(ddl)

    def test_valor_fora_do_padrao_nao_migra(self):
        for enums in (["winrm_test", "valor'com'quote"], ["winrm_test", "com espaço"],
                      ["winrm_test", "back\\slash"]):
            with self.subTest(enums=enums):
                self.assertIsNone(main._enum_add_value_ddl(
                    "activity_log", "activity_type", enum_column(enums), "identity_not_confirmed"))

    def test_coluna_inexistente_ou_sem_enum_nao_migra(self):
        self.assertIsNone(main._enum_add_value_ddl("activity_log", "activity_type", None, "x"))
        self.assertIsNone(main._enum_add_value_ddl(
            "activity_log", "activity_type", {"name": "activity_type", "type": str}, "x"))

    def test_coluna_nulavel_com_default_preserva_atributos(self):
        ddl = main._enum_add_value_ddl(
            "activity_log", "activity_type",
            enum_column(["winrm_test"], nullable=True, default="'winrm_test'"),
            "identity_not_confirmed")
        self.assertTrue(ddl.endswith(" NULL DEFAULT 'winrm_test'"), ddl)


if __name__ == "__main__":
    unittest.main()
