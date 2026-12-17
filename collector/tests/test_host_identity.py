"""Testes da identidade da máquina remota no collector separado (issue #4).

Entradas sintéticas: nenhuma conexão WinRM/DNS real é feita (o resolvedor é
substituído por um stub). A comparação é a mesma do backend (issue #2).

Rodar na raiz do repo (só stdlib; o teste do fluxo do WinRMCollector é pulado
se pywinrm não estiver instalado):

    python3 -m unittest discover -s collector/tests -t . -v
"""

import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from collector.host_identity import (
    HostIdentityError,
    confirm_host_identity,
    is_ip_address,
    names_match,
    normalize_netbios,
    pick_remote_name,
)


def fake_resolver(ip="192.168.0.50"):
    calls = []

    def _resolve(target):
        calls.append(target)
        return ip

    return _resolve, calls


class NamesMatchTests(unittest.TestCase):
    def test_mesmo_nome(self):
        self.assertTrue(names_match("SRV-WEB-01", "SRV-WEB-01"))

    def test_maiusculas_e_espacos(self):
        self.assertTrue(names_match("srv-web-01", "  SRV-WEB-01 "))

    def test_fqdn_pedido_contra_computername(self):
        self.assertTrue(names_match("srv-web-01.empresa.local", "SRV-WEB-01"))

    def test_computername_contra_fqdn_remoto(self):
        self.assertTrue(names_match("SRV-WEB-01", "srv-web-01.empresa.local"))

    def test_nome_diferente_nao_bate(self):
        self.assertFalse(names_match("SRV-WEB-01", "SRV-BKP-02"))

    def test_netbios_truncado_em_15_caracteres(self):
        # Nomes NetBIOS têm no máximo 15 caracteres; o FQDN longo trunca no
        # mesmo prefixo dos dois lados e continua batendo.
        self.assertTrue(names_match(
            "srv-windows-server-01.empresa.local",
            "SRV-WINDOWS-SERVER-01",
        ))

    def test_vazio_nunca_bate(self):
        self.assertFalse(names_match("SRV-WEB-01", ""))
        self.assertFalse(names_match("", "SRV-WEB-01"))
        self.assertFalse(names_match("SRV-WEB-01", None))

    def test_normalize_netbios(self):
        self.assertEqual(normalize_netbios("srv-web-01.empresa.local"), "SRV-WEB-01")
        self.assertEqual(normalize_netbios("abcdefghijklmnopqrstuvwxyz"), "ABCDEFGHIJKLMNO")
        self.assertEqual(normalize_netbios(None), "")

    def test_is_ip_address(self):
        self.assertTrue(is_ip_address("192.168.0.10"))
        self.assertTrue(is_ip_address("::1"))
        self.assertFalse(is_ip_address("srv-web-01"))
        self.assertFalse(is_ip_address("srv-web-01.empresa.local"))


class PickRemoteNameTests(unittest.TestCase):
    def test_prefere_dns_hostname(self):
        self.assertEqual(
            pick_remote_name({"computer_name": "SRV01", "dns_hostname": "srv01.empresa.local"}),
            "srv01.empresa.local",
        )

    def test_cai_para_computer_name(self):
        self.assertEqual(
            pick_remote_name({"computer_name": "SRV01", "dns_hostname": "", "net_name": "x"}),
            "SRV01",
        )

    def test_cai_para_net_name(self):
        self.assertEqual(
            pick_remote_name({"computer_name": None, "net_name": " SRV01 "}),
            "SRV01",
        )

    def test_json_sem_nome(self):
        self.assertIsNone(pick_remote_name({}))
        self.assertIsNone(pick_remote_name({"computer_name": "  "}))
        self.assertIsNone(pick_remote_name(None))
        self.assertIsNone(pick_remote_name(["SRV01"]))


class ConfirmHostIdentityTests(unittest.TestCase):
    def test_nome_certo_retorna_nome_remoto(self):
        resolve, calls = fake_resolver()
        self.assertEqual(
            confirm_host_identity("srv-web-01.empresa.local", "SRV-WEB-01", resolve),
            "SRV-WEB-01",
        )
        self.assertEqual(calls, [])  # não resolve DNS quando bate

    def test_nome_diferente_aborta_com_diagnostico(self):
        resolve, calls = fake_resolver("192.168.0.77")
        with self.assertRaises(HostIdentityError) as ctx:
            confirm_host_identity("srv-web-01.empresa.local", "SRV-BKP-02", resolve)
        err = ctx.exception
        self.assertEqual(err.category, "identity_mismatch")
        self.assertEqual(err.requested, "srv-web-01.empresa.local")
        self.assertEqual(err.resolved_ip, "192.168.0.77")
        self.assertEqual(err.remote_name, "SRV-BKP-02")
        self.assertIn("SRV-BKP-02", str(err))
        self.assertIn("192.168.0.77", str(err))
        self.assertEqual(calls, ["srv-web-01.empresa.local"])

    def test_nome_diferente_sem_dns_resolvido(self):
        resolve, _ = fake_resolver(None)
        with self.assertRaises(HostIdentityError) as ctx:
            confirm_host_identity("SRV-WEB-01", "SRV-BKP-02", resolve)
        self.assertEqual(ctx.exception.category, "identity_mismatch")
        self.assertIsNone(ctx.exception.resolved_ip)

    def test_nome_remoto_ilegivel_aborta(self):
        for remote in (None, "", "   "):
            with self.subTest(remote=remote):
                resolve, _ = fake_resolver()
                with self.assertRaises(HostIdentityError) as ctx:
                    confirm_host_identity("SRV-WEB-01", remote, resolve)
                self.assertEqual(ctx.exception.category, "identity_unreadable")
                self.assertEqual(ctx.exception.requested, "SRV-WEB-01")

    def test_hostname_so_por_ip_aborta(self):
        resolve, calls = fake_resolver()
        with self.assertRaises(HostIdentityError) as ctx:
            confirm_host_identity("192.168.0.10", "SRV-WEB-01", resolve)
        self.assertEqual(ctx.exception.category, "identity_ip")
        self.assertEqual(calls, [])


try:
    from collector.winrm_collector import WinRMCollector
    HAS_WINRM = True
except Exception:  # pywinrm ausente no host de teste
    HAS_WINRM = False


class FakeSession:
    """Sessão WinRM sintética: devolve o JSON da identidade e registra scripts."""

    def __init__(self, identity_payload, fail_identity=False):
        self.identity_payload = identity_payload
        self.fail_identity = fail_identity
        self.scripts = []

    def run_ps(self, script):
        self.scripts.append(script)
        if "COMPUTERNAME" in script:  # script de identidade (ps_identity)
            if self.fail_identity:
                return SimpleNamespace(status_code=1, std_out=b"", std_err=b"boom")
            out = json.dumps(self.identity_payload).encode("utf-8")
            return SimpleNamespace(status_code=0, std_out=out, std_err=b"")
        return SimpleNamespace(status_code=0, std_out=b"{}", std_err=b"")


@unittest.skipUnless(HAS_WINRM, "pywinrm não instalado")
class CollectIdentityFlowTests(unittest.TestCase):
    def make_collector(self, session):
        collector = WinRMCollector({})
        connects = []

        def fake_connect(hostname, operation_timeout_sec=60, read_timeout_sec=90):
            connects.append(hostname)
            return session

        collector._connect = fake_connect
        return collector, connects

    def setUp(self):
        # Nunca resolve DNS de verdade nos testes de fluxo
        patcher = patch("collector.winrm_collector.resolve_ip", lambda target: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_nome_diferente_nao_coleta_nada(self):
        session = FakeSession({"computer_name": "SRV-BKP-02", "dns_hostname": "srv-bkp-02.empresa.local"})
        collector, connects = self.make_collector(session)
        with self.assertRaises(HostIdentityError) as ctx:
            collector.collect("srv-web-01.empresa.local")
        self.assertEqual(ctx.exception.category, "identity_mismatch")
        self.assertEqual(connects, ["srv-web-01.empresa.local"])  # uma única sessão
        self.assertEqual(len(session.scripts), 1)  # só o script de identidade

    def test_identidade_ilegivel_nao_coleta_nada(self):
        session = FakeSession({}, fail_identity=True)
        collector, connects = self.make_collector(session)
        with self.assertRaises(HostIdentityError) as ctx:
            collector.collect("SRV-WEB-01")
        self.assertEqual(ctx.exception.category, "identity_unreadable")
        self.assertEqual(len(session.scripts), 1)

    def test_hostname_ip_aborta_antes_de_conectar(self):
        session = FakeSession({})
        collector, connects = self.make_collector(session)
        with self.assertRaises(HostIdentityError) as ctx:
            collector.collect("192.168.0.10")
        self.assertEqual(ctx.exception.category, "identity_ip")
        self.assertEqual(connects, [])
        self.assertEqual(session.scripts, [])

    def test_nome_certo_coleta_e_confere_cada_sessao(self):
        session = FakeSession({"computer_name": "SRV-WEB-01"})
        collector, connects = self.make_collector(session)
        data = collector.collect("srv-web-01.empresa.local")
        self.assertEqual(data["hostname"], "srv-web-01.empresa.local")
        # Sessões: principal, licenças, hotfixes e pending updates — todas conferidas
        self.assertEqual(len(connects), 4)
        identity_runs = [s for s in session.scripts if "COMPUTERNAME" in s]
        self.assertEqual(len(identity_runs), 4)


if __name__ == "__main__":
    unittest.main()
