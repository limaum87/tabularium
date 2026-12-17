"""Tabularium Collector — Identidade da máquina remota (issue #4).

Mesma regra do backend (`backend/app/collector/winrm_collect.py`, issue #2):
o nome que a máquina remota reporta tem que bater com o hostname usado na
conexão. Host cadastrado só por IP não tem nome para conferir e é abortado;
nome remoto ilegível também aborta; nome remoto diferente é registro DNS
desatualizado e aborta.

Módulo sem dependências de terceiros (só stdlib) para ser testável
isoladamente — ver `collector/tests/test_host_identity.py`.
"""

import ipaddress
import socket
import threading


class HostIdentityError(RuntimeError):
    """Identidade da máquina remota não confirmada — operação abortada."""

    def __init__(self, message, category="identity_mismatch", requested=None,
                 resolved_ip=None, remote_name=None):
        super().__init__(message)
        self.category = category
        self.requested = requested
        self.resolved_ip = resolved_ip
        self.remote_name = remote_name


def is_ip_address(name):
    """Retorna True se a string é um endereço IP (v4 ou v6), não um hostname."""
    try:
        ipaddress.ip_address(str(name).strip())
        return True
    except ValueError:
        return False


def normalize_netbios(name):
    """Normaliza um nome para comparação NetBIOS: parte antes do primeiro
    ponto, maiúsculas, primeiros 15 caracteres."""
    if not name:
        return ""
    return str(name).strip().split(".")[0].upper()[:15]


def names_match(expected_hostname, remote_name):
    """Função pura: o nome reportado pela máquina remota bate com o hostname
    pedido na conexão?"""
    expected = normalize_netbios(expected_hostname)
    remote = normalize_netbios(remote_name)
    if not expected or not remote:
        return False
    return expected == remote


def pick_remote_name(data):
    """Escolhe o nome remoto do JSON lido na sessão. None se ausente/vazio.

    Mesma ordem de preferência do backend: DNSHostName, COMPUTERNAME,
    `[System.Net.Dns]::GetHostName()`.
    """
    if not isinstance(data, dict):
        return None
    for key in ("dns_hostname", "computer_name", "net_name"):
        value = data.get(key)
        if value and str(value).strip():
            return str(value).strip()
    return None


def resolve_ip(target, timeout_sec=5):
    """Primeiro IP do DNS para o target, com prazo controlado (diagnóstico de
    registro DNS desatualizado; nunca confirma identidade). None se falhar ou
    estourar o prazo."""
    if not target:
        return None
    holder = []

    def _worker():
        try:
            infos = socket.getaddrinfo(str(target), None)
            ips = []
            for family in (socket.AF_INET, socket.AF_INET6):
                for af, _, _, _, addr in infos:
                    if af == family and addr[0] not in ips:
                        ips.append(addr[0])
            holder.append(ips[0] if ips else None)
        except Exception:
            holder.append(None)

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    t.join(timeout=timeout_sec)
    if t.is_alive():
        return None  # prazo estourou; a thread daemon não bloqueia o chamador
    return holder[0] if holder else None


def abort_if_ip(hostname):
    """Hostname é um IP: não há nome para conferir — aborta antes de conectar."""
    if is_ip_address(hostname):
        raise HostIdentityError(
            f"Host cadastrado só por IP ({hostname}); identidade não confirmável — operação abortada.",
            category="identity_ip", requested=hostname,
        )


def confirm_host_identity(expected_hostname, remote_name, resolve_ip_fn=None):
    """Função pura: confere o nome remoto lido na sessão contra o hostname
    pedido na conexão.

    Retorna o nome remoto confirmado quando bate. Levanta HostIdentityError em:
    - hostname pedido é IP (`identity_ip`);
    - não foi possível ler o nome remoto (`identity_unreadable`);
    - nome remoto difere do pedido (`identity_mismatch`).

    `resolve_ip_fn(target)` é chamado só nos erros, para o diagnóstico do IP
    resolvido (DNS desatualizado).
    """
    abort_if_ip(expected_hostname)

    if not remote_name or not str(remote_name).strip():
        resolved = resolve_ip_fn(expected_hostname) if resolve_ip_fn else None
        raise HostIdentityError(
            f"Não foi possível ler o nome da máquina remota ({expected_hostname}); operação abortada.",
            category="identity_unreadable", requested=expected_hostname, resolved_ip=resolved,
        )

    remote_name = str(remote_name).strip()
    if not names_match(expected_hostname, remote_name):
        resolved = resolve_ip_fn(expected_hostname) if resolve_ip_fn else None
        if resolved:
            msg = (f"Nome {expected_hostname} resolve para IP {resolved}, que responde como "
                   f"{remote_name} — registro DNS desatualizado. Operação abortada.")
        else:
            msg = (f"Nome {expected_hostname} responde como {remote_name} — "
                   f"registro DNS desatualizado. Operação abortada.")
        raise HostIdentityError(
            msg,
            category="identity_mismatch",
            requested=expected_hostname,
            resolved_ip=resolved,
            remote_name=remote_name,
        )
    return remote_name
