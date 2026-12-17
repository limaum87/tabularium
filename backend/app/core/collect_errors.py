"""Issue #7 — motivo da última falha de coleta por host.

`hosts.last_collect_error` guarda um JSON simples com categoria e detalhes:

    {"category": "identity_mismatch", "message": "...", "source": "auto",
     "requested": "PC-01", "resolved_ip": "10.0.0.5", "remote_name": "PC-OLD"}

O frontend (frontend/js/collect-error.js) faz o parse e monta a mensagem em
PT-BR; texto que não for JSON é exibido como está (fallback). Nenhum segredo
entra nesse texto: sempre passe as credenciais configuradas em scrub_secrets()
antes de gravar a mensagem da exceção.

Categorias conhecidas pelo frontend:
    identity_mismatch, identity_ip, identity_unreadable — HostIdentityError
    conn_refused, conn_timeout, dns_unresolved, auth_failed — conexão WinRM/SSH
    winrm_unavailable — checkin: host online, sem WinRM nem SSH
    unexpected — qualquer outra falha
"""

import json
from datetime import datetime

MAX_MESSAGE_LEN = 500  # truncamento da mensagem gravada (issue pede ~500)
MAX_FIELD_LEN = 150    # truncamento dos campos estruturados (nomes/IPs)


def scrub_secrets(text, secrets):
    """Remove credenciais configuradas do texto de um erro (best effort).

    Não há tamanho mínimo: uma senha curta configurada também é segredo e não
    pode aparecer no texto gravado/exibido (o campo vai para o HostResponse).
    Segredos são aplicados do mais longo para o mais curto para evitar que um
    prefixo curto impeça a remoção do segredo completo.
    """
    if not text:
        return text
    cleaned = str(text)
    ordered = sorted((str(s) for s in (secrets or []) if s), key=len, reverse=True)
    for secret in ordered:
        cleaned = cleaned.replace(secret, "***")
    return cleaned


def _inner_exceptions(exc):
    """Exceções agregadas: paramiko NoValidConnectionsError.errors (dict) e
    ExceptionGroup.exceptions (list)."""
    inner = getattr(exc, "errors", None)
    if inner is None:
        inner = getattr(exc, "exceptions", None)
    if isinstance(inner, dict):
        return list(inner.values())
    if isinstance(inner, (list, tuple)):
        return list(inner)
    return []


def _exception_parts(exc, depth=0):
    """Lista (nome_da_classe, mensagem) da exceção e das que ela agrega."""
    parts = [(type(exc).__name__, str(exc))]
    if depth < 3:
        for sub in _inner_exceptions(exc):
            if isinstance(sub, BaseException):
                parts.extend(_exception_parts(sub, depth + 1))
    return parts


def classify_connect_error(exc):
    """Classifica uma exceção (ou mensagem) de conexão WinRM/SSH.

    Reconhece por nome de classe + trechos de mensagem, cobrindo pywinrm 0.5
    (InvalidCredentialsError / WinRMTransportError), requests e paramiko.
    Exceções agregadas (NoValidConnectionsError, ExceptionGroup) são abertas:
    a mensagem externa perde o motivo real (ex.: "Unable to connect to port
    22" sem "refused"), que está nas exceções internas.
    """
    if isinstance(exc, BaseException):
        parts = _exception_parts(exc)
        cls = " ".join(name.lower() for name, _ in parts)
        text = " | ".join(f"{name}: {msg}" for name, msg in parts)
    else:
        cls = ""
        text = str(exc or "")
    low = text.lower()

    # 1) Autenticação — checa antes de refused/timeout porque "credentials
    #    were rejected" do pywinrm contém "rejected".
    if ("auth" in cls
            or "credentials were rejected" in low
            or "authentication failed" in low
            or "failed to authenticate" in low
            or "unauthorized" in low
            or "logon failure" in low
            or "access is denied" in low
            or "code 401" in low):
        return "auth_failed"
    # 2) Timeout (socket.timeout, requests.ConnectTimeout/ReadTimeout,
    #    WinRMOperationTimeoutError, TimeoutError)
    if "timeout" in cls or "timed out" in low or "timeout" in low:
        return "conn_timeout"
    # 3) Recusado/resetado (ConnectionRefusedError, "[Errno 111] Connection refused")
    if ("refused" in cls or "refused" in low
            or "actively rejected" in low
            or "reset by peer" in low
            or "connection aborted" in low):
        return "conn_refused"
    # 4) DNS não resolve o nome (socket.gaierror)
    if ("getaddrinfo" in low
            or "gaierror" in cls
            or "failed to resolve" in low
            or "name or service not known" in low
            or "temporary failure in name resolution" in low
            or "no such host" in low
            or "nodename nor servname" in low):
        return "dns_unresolved"
    return "unexpected"


def collect_error_secrets(db):
    """Credenciais configuradas no banco, para scrub das mensagens de erro.

    Devolve o valor como está e a versão sem espaços nas pontas: se a senha
    configurada tiver espaços, nenhuma das duas formas pode vazar.
    """
    from app.core.database import Setting

    rows = db.query(Setting).filter(
        Setting.category.in_(("winrm", "ssh", "ad")),
        Setting.key.in_(("password", "key_passphrase", "private_key")),
    ).all()
    values = []
    for r in rows:
        if not r.value:
            continue
        values.append(r.value)
        stripped = r.value.strip()
        if stripped and stripped != r.value:
            values.append(stripped)
    return values


def host_responds_ping(hostname):
    """Ping ao vivo (ICMP) para decidir se um host sem resposta está offline.

    Regra da issue #7: host sem ping continua offline e não vira erro de
    coleta. O ping_status gravado pelo sweep pode estar velho (a máquina pode
    ter desligado depois do último sweep online), então a decisão usa um ping
    novo no momento da falha. Mesmo comando do ping sweep do backend.
    """
    if not hostname:
        return False
    import subprocess

    try:
        result = subprocess.run(
            ["ping", "-c", "1", "-W", "2", str(hostname)],
            capture_output=True, text=True, timeout=5,
        )
        return result.returncode == 0
    except Exception:
        return False


def should_record_connect_error(category, hostname):
    """Distingue ausência de resposta de falha em host acessível.

    - Conexão recusada ou credencial negada provam que a máquina respondeu
      (o host fechou/negou a conexão): grava sempre.
    - Timeout, DNS que não resolve e erro inesperado podem ser só a máquina
      desligada: grava apenas se um ping ao vivo confirmar que responde agora.
    """
    if category in ("conn_refused", "auth_failed"):
        return True
    return host_responds_ping(hostname)


def record_collect_error(host, category, message, source, **extra):
    """Grava categoria + detalhes em hosts.last_collect_error (JSON).

    Não faz commit — o chamador comita, no padrão do log_activity.
    """
    payload = {
        "category": str(category or "unexpected")[:40],
        "message": str(message or "")[:MAX_MESSAGE_LEN],
        "source": str(source or "")[:20],
    }
    for key, value in extra.items():
        if value is not None and str(value).strip():
            payload[key] = str(value).strip()[:MAX_FIELD_LEN]
    host.last_collect_error = json.dumps(payload, ensure_ascii=False)
    host.last_collect_error_at = datetime.utcnow()


def record_identity_error(host, exc, source):
    """Grava um HostIdentityError com os campos estruturados da exceção."""
    record_collect_error(
        host,
        getattr(exc, "category", None) or "identity_mismatch",
        str(exc),
        source,
        requested=getattr(exc, "requested", None),
        resolved_ip=getattr(exc, "resolved_ip", None),
        remote_name=getattr(exc, "remote_name", None),
    )


def clear_collect_error(host):
    """Limpa o erro após uma coleta concluída com sucesso."""
    host.last_collect_error = None
    host.last_collect_error_at = None
