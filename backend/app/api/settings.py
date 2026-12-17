import json
from datetime import datetime
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel
from typing import Optional

from app.core.database import get_db, Setting, ApiKey
from app.core.security import require_role, generate_api_key
from app.core.patch_updates import (
    SETTING_KEY_IGNORE_DRIVERS, SETTING_CATEGORY_PATCHES, parse_bool_setting,
)
from app.core.ad_filter import (
    SETTING_KEY_STALE_DAYS, DEFAULT_STALE_DAYS, MAX_STALE_DAYS,
    parse_stale_days_strict,
)

router = APIRouter(prefix="/api/settings", tags=["settings"])


# ---- Schemas ----

class SettingInput(BaseModel):
    key: str
    value: str
    category: str = "general"


class SettingsBatch(BaseModel):
    settings: list[SettingInput]


class LdapTestInput(BaseModel):
    server: str
    bind_dn: str
    password: str
    base_dn: str
    search_filter: str = "(objectClass=computer)"


class WinrmTestInput(BaseModel):
    hostname: str
    username: str
    password: str
    scheme: str = "http"
    port: int = 5985


class SshTestInput(BaseModel):
    hostname: str
    username: str
    private_key: str
    key_passphrase: str = ""
    port: int = 22


class DnsApplyInput(BaseModel):
    dns_servers: str  # IPs separados por vírgula, ex: "10.0.0.1,10.0.0.2"
    search_domain: str = ""  # ex: "empresa.local"


class DnsTestInput(BaseModel):
    hostname: str  # nome para testar resolução, ex: "wir-adm-01"


class ApiKeyCreateInput(BaseModel):
    name: str


# ---- API Keys ----

@router.get("/apikeys")
def list_api_keys(db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Lista as API keys (sem expor a chave completa)."""
    keys = db.query(ApiKey).order_by(ApiKey.created_at.desc()).all()
    return [
        {
            "id": k.id,
            "name": k.name,
            "key_prefix": k.key_prefix,
            "is_active": k.is_active,
            "last_used_at": k.last_used_at.isoformat() if k.last_used_at else None,
            "created_at": k.created_at.isoformat() if k.created_at else None,
        }
        for k in keys
    ]


@router.post("/apikeys")
def create_api_key(body: ApiKeyCreateInput, db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Cria uma API key. A chave completa é retornada UMA única vez."""
    if not body.name.strip():
        raise HTTPException(status_code=422, detail="Nome obrigatório")
    full_key, prefix, key_hash = generate_api_key()
    k = ApiKey(name=body.name.strip(), key_prefix=prefix, key_hash=key_hash)
    db.add(k)
    db.commit()
    db.refresh(k)
    return {
        "id": k.id,
        "name": k.name,
        "key": full_key,  # exibida apenas nesta resposta
        "key_prefix": k.key_prefix,
        "created_at": k.created_at.isoformat(),
    }


@router.put("/apikeys/{key_id}")
def toggle_api_key(key_id: int, is_active: bool, db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Ativa/desativa uma API key."""
    k = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not k:
        raise HTTPException(status_code=404, detail="API key não encontrada")
    k.is_active = is_active
    db.commit()
    return {"id": k.id, "is_active": k.is_active}


@router.delete("/apikeys/{key_id}")
def delete_api_key(key_id: int, db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Revoga (remove) uma API key."""
    k = db.query(ApiKey).filter(ApiKey.id == key_id).first()
    if not k:
        raise HTTPException(status_code=404, detail="API key não encontrada")
    db.delete(k)
    db.commit()
    return {"detail": "API key removida"}


# ---- CRUD ----

@router.get("")
def list_settings(db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Lista todas as configurações agrupadas por categoria."""
    rows = db.query(Setting).order_by(Setting.category, Setting.key).all()
    result = {}
    for r in rows:
        cat = r.category
        if cat not in result:
            result[cat] = {}
        # Tenta fazer parse de JSON, senão retorna string
        try:
            result[cat][r.key] = json.loads(r.value)
        except (json.JSONDecodeError, TypeError):
            result[cat][r.key] = r.value
    return result


@router.put("")
def save_settings(body: SettingsBatch, db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Salva um lote de configurações (upsert)."""
    now = datetime.utcnow()
    # Valida/normaliza antes de gravar: patches/ignore_drivers só aceita booleano
    # reconhecido e é sempre gravado como "true"/"false" na categoria patches
    # (mesma regra de leitura em patch_updates.parse_bool_setting).
    prepared = []
    for item in body.settings:
        value = item.value
        category = item.category
        if item.key == SETTING_KEY_IGNORE_DRIVERS:
            parsed = parse_bool_setting(value, default=None)
            if parsed is None:
                raise HTTPException(
                    status_code=422,
                    detail="ignore_drivers deve ser true ou false",
                )
            value = "true" if parsed else "false"
            category = SETTING_CATEGORY_PATCHES
        elif item.key == SETTING_KEY_STALE_DAYS:
            # ad.stale_days (issue #10): inteiro de 0 a MAX_STALE_DAYS;
            # 0 desliga o filtro por data
            parsed = parse_stale_days_strict(value)
            if parsed is None:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        "Ignorar contas sem logon (ad.stale_days) deve ser um "
                        f"número inteiro entre 0 e {MAX_STALE_DAYS} "
                        f"(default {DEFAULT_STALE_DAYS})"
                    ),
                )
            value = str(parsed)
        prepared.append((item.key, value, category))

    for key, value, category in prepared:
        existing = db.query(Setting).filter(Setting.key == key).first()
        if existing:
            existing.value = value
            existing.category = category
            existing.updated_at = now
        else:
            db.add(Setting(key=key, value=value, category=category, updated_at=now))
    db.commit()
    return {"detail": "Configurações salvas"}


# ---- Testes de Conexão ----

@router.post("/test-ldap")
def test_ldap(body: LdapTestInput, _=Depends(require_role("admin"))):
    """Testa conexão LDAP e retorna quantidade de computadores encontrados."""
    try:
        from ldap3 import Server, Connection, ALL, SUBTREE
    except ImportError:
        raise HTTPException(status_code=500, detail="Biblioteca ldap3 não instalada no backend")

    try:
        server = Server(body.server, get_info=ALL, connect_timeout=10)
        conn = Connection(server, user=body.bind_dn, password=body.password, auto_bind=True, read_only=True)

        conn.search(
            search_base=body.base_dn,
            search_filter=body.search_filter,
            search_scope=SUBTREE,
            attributes=["cn", "name"],
        )

        count = len(conn.entries)
        hosts = []
        for entry in conn.entries[:20]:  # Limita a 20 para preview
            name = ""
            if hasattr(entry, "cn") and entry.cn.value:
                name = entry.cn.value
            elif hasattr(entry, "name") and entry.name.value:
                name = entry.name.value
            if name:
                hosts.append(name)

        conn.unbind()

        return {
            "success": True,
            "message": f"Conexão OK — {count} computadores encontrados",
            "total": count,
            "preview": hosts,
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Falha na conexão: {str(e)[:200]}",
            "total": 0,
            "preview": [],
        }


@router.post("/test-winrm")
def test_winrm(body: WinrmTestInput, _=Depends(require_role("admin"))):
    """Testa conexão WinRM com um host específico."""
    try:
        import winrm
    except ImportError:
        raise HTTPException(status_code=500, detail="Biblioteca pywinrm não instalada no backend")

    try:
        endpoint = f"{body.scheme}://{body.hostname}:{body.port}"
        session = winrm.Session(
            endpoint,
            auth=(body.username, body.password),
            transport="ntlm",
            server_cert_validation="ignore",
        )

        # Executa comando simples
        result = session.run_ps("Write-Output 'OK'")
        stdout = result.std_out.decode("utf-8", errors="replace").strip()

        return {
            "success": True,
            "message": f"WinRM OK — resposta: {stdout}",
            "hostname": body.hostname,
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Falha WinRM: {str(e)[:200]}",
            "hostname": body.hostname,
        }


@router.post("/test-ssh")
def test_ssh(body: SshTestInput, _=Depends(require_role("admin"))):
    """Testa conexão SSH com um host Linux usando chave privada."""
    try:
        import paramiko
        import io
    except ImportError:
        raise HTTPException(status_code=500, detail="Biblioteca paramiko não instalada no backend")

    if not body.private_key:
        return {"success": False, "message": "Chave privada não informada", "hostname": body.hostname}

    try:
        # Carrega a chave privada
        key_file = io.StringIO(body.private_key)
        try:
            pkey = paramiko.RSAKey.from_private_key(
                key_file, password=body.key_passphrase or None
            )
        except paramiko.SSHException:
            # Tenta Ed25519
            key_file = io.StringIO(body.private_key)
            pkey = paramiko.Ed25519Key.from_private_key(
                key_file, password=body.key_passphrase or None
            )

        # Conecta
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(
            hostname=body.hostname,
            port=body.port,
            username=body.username,
            pkey=pkey,
            timeout=10,
            look_for_keys=False,
            allow_agent=False,
        )

        # Testa comando simples
        _, stdout, _ = client.exec_command("uname -a", timeout=10)
        output = stdout.read().decode("utf-8", errors="replace").strip()
        client.close()

        return {
            "success": True,
            "message": f"SSH OK — {output}",
            "hostname": body.hostname,
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Falha SSH: {str(e)[:200]}",
            "hostname": body.hostname,
        }
def apply_dns(body: DnsApplyInput, _=Depends(require_role("admin"))):
    """Aplica DNS customizado no /etc/resolv.conf do container."""
    import os

    dns_ips = [ip.strip() for ip in body.dns_servers.split(",") if ip.strip()]
    if not dns_ips:
        return {"success": False, "message": "Nenhum DNS válido informado"}

    # Valida formato IP básico
    import re
    ip_pattern = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,}$")
    for ip in dns_ips:
        if not ip_pattern.match(ip):
            return {"success": False, "message": f"IP inválido: {ip}"}

    resolv_path = "/etc/resolv.conf"

    # Monta o conteúdo do resolv.conf
    lines = []

    # Search domain
    search = body.search_domain.strip()
    if search:
        lines.append(f"search {search}")

    # Preserva DNS interno do Docker (resolve nomes de containers)
    lines.append("nameserver 127.0.0.11")

    # Adiciona DNS customizado da rede
    for ip in dns_ips:
        lines.append(f"nameserver {ip}")

    # Options do Docker
    lines.append("options edns0 trust-ad ndots:0")

    try:
        # Se for symlink para arquivo read-only, remove e recria como arquivo normal
        if os.path.islink(resolv_path):
            os.unlink(resolv_path)

        with open(resolv_path, "w") as f:
            f.write("\n".join(lines) + "\n")

        # Força flush do resolver do glibc
        try:
            with open("/proc/net/pnp", "r"):
                pass
        except Exception:
            pass

        return {
            "success": True,
            "message": f"DNS aplicado: {', '.join(dns_ips)}" + (f" | Search: {search}" if search else ""),
            "dns_servers": dns_ips,
            "search_domain": search,
        }
    except PermissionError:
        return {
            "success": False,
            "message": "Sem permissão para escrever /etc/resolv.conf. Execute o container como root.",
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Erro ao aplicar DNS: {str(e)[:200]}",
        }


@router.post("/test-dns")
def test_dns(body: DnsTestInput, _=Depends(require_role("admin"))):
    """Testa resolução DNS de um hostname dentro do container."""
    import socket

    hostname = body.hostname.strip()
    if not hostname:
        return {"success": False, "message": "Hostname vazio"}

    # Mostra o resolv.conf atual
    resolv_content = ""
    try:
        with open("/etc/resolv.conf", "r") as f:
            resolv_content = f.read().strip()
    except Exception:
        pass

    try:
        results = socket.getaddrinfo(hostname, None)
        ips = list(set(addr[4][0] for addr in results))
        return {
            "success": True,
            "message": f"{hostname} resolveu para: {', '.join(ips)}",
            "hostname": hostname,
            "ips": ips,
            "resolv_conf": resolv_content,
        }
    except socket.gaierror as e:
        return {
            "success": False,
            "message": f"Falha ao resolver '{hostname}': {str(e)}",
            "hostname": hostname,
            "ips": [],
            "resolv_conf": resolv_content,
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"Erro: {str(e)[:200]}",
            "hostname": hostname,
            "ips": [],
            "resolv_conf": resolv_content,
        }


@router.delete("/{key}")
def delete_setting(key: str, db: Session = Depends(get_db), _=Depends(require_role("admin"))):
    """Remove uma configuração."""
    s = db.query(Setting).filter(Setting.key == key).first()
    if not s:
        raise HTTPException(status_code=404, detail="Configuração não encontrada")
    db.delete(s)
    db.commit()
    return {"detail": "Configuração removida"}
