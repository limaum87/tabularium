import re
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
import os
import asyncio
import subprocess
from datetime import datetime, timedelta

from app.core.database import engine, Base, SessionLocal, User, Host, HostDistro
from app.core.config import settings
from app.core.security import hash_password
from app.api import auth, users, hosts, reports, settings as settings_api, discovery, activity, vulnerabilities, tasks

# ---- Background Tasks ----

PING_INTERVAL = 300  # 5 minutos
PING_LOG_INTERVAL = 3600  # log a cada 1 hora
COLLECT_INTERVAL = 21600  # 6 horas (padrão, pode ser alterado no banco)
COLLECT_STARTUP_DELAY = 60  # espera 60s antes da primeira coleta
NET_DISCOVERY_INTERVAL = 86400  # 24 horas (1x por dia)
NET_DISCOVERY_STARTUP_DELAY = 120  # espera 2 min antes do primeiro scan
AD_DISCOVERY_INTERVAL = 259200  # 3 dias (1x a cada 3 dias)
AD_DISCOVERY_STARTUP_DELAY = 180  # espera 3 min antes do primeiro scan
VULN_SYNC_INTERVAL = 86400  # 24 horas (sync CVE MSRC 1x por dia)
VULN_SYNC_STARTUP_DELAY = 300  # espera 5 min antes do primeiro sync

_ping_task = None
_collect_task = None
_net_discovery_task = None
_ad_discovery_task = None
_vuln_sync_task = None
_last_ping_log = None
_last_collect_log = None
_next_ping_at = None       # datetime da próxima execução de ping sweep
_next_collect_at = None    # datetime da próxima execução de coleta automática
_next_net_discovery_at = None  # datetime do próximo network discovery
_next_ad_discovery_at = None   # datetime do próximo AD discovery


async def _ping_loop():
    """Background task: faz ping em todos os hosts a cada 5 minutos."""
    global _last_ping_log, _next_ping_at
    while True:
        try:
            _next_ping_at = datetime.utcnow() + timedelta(seconds=PING_INTERVAL)
            await asyncio.sleep(PING_INTERVAL)
            should_log = False
            now_ts = asyncio.get_event_loop().time()
            if _last_ping_log is None or (now_ts - _last_ping_log) >= PING_LOG_INTERVAL:
                should_log = True
                _last_ping_log = now_ts
            # Roda em thread pool para não bloquear o event loop
            await asyncio.to_thread(_run_ping_sweep, should_log)
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[ping-sweep] Erro: {e}")


def _run_ping_sweep(log=False):
    """Pinga todos os hosts ativos e atualiza ping_status."""
    from datetime import datetime
    from app.collector.winrm_collect import resolve_ip
    db = SessionLocal()
    try:
        active_hosts = db.query(Host).filter(Host.is_legacy == False).all()
        if not active_hosts:
            return

        now = datetime.utcnow()
        online_count = 0
        offline_count = 0

        for host in active_hosts:
            try:
                result = subprocess.run(
                    ["ping", "-c", "1", "-W", "2", host.hostname],
                    capture_output=True, text=True, timeout=5
                )
                if result.returncode == 0:
                    host.ping_status = "online"
                    online_count += 1
                else:
                    host.ping_status = "offline"
                    offline_count += 1
            except Exception:
                host.ping_status = "offline"
                offline_count += 1
            host.last_ping = now
            # Registra o que o DNS diz hoje sobre o hostname (não regrava o IP do host —
            # o ping não confirma identidade; serve só para detectar divergência).
            # Guarda o primeiro A (ou IPv6 sem A); alerta compara com essa observação,
            # inclusive se outro A foi corroborado pela máquina durante a coleta.
            # resolve_ip tem prazo controlado (thread + timeout) para não travar a
            # varredura com resolver lento/indisponível.
            host.dns_ip = resolve_ip(host.hostname)
            host.dns_checked_at = now

        db.commit()

        # Activity log para ping sweep automático (apenas quando log=True)
        if log:
            try:
                from app.api.activity import log_activity
                log_activity(db,
                    activity_type="ping_sweep",
                    status="success",
                    message=f"Ping sweep automático: {online_count} online, {offline_count} offline de {len(active_hosts)} hosts",
                    details={"online": online_count, "offline": offline_count, "total": len(active_hosts)},
                    source="system",
                )
                db.commit()
            except Exception as e:
                print(f"[ping-sweep] Erro ao registrar log: {e}")

        print(f"[ping-sweep] {len(active_hosts)} hosts verificados — online: {online_count} | offline: {offline_count}")
    except Exception as e:
        print(f"[ping-sweep] Erro geral: {e}")
    finally:
        db.close()


# ---- Coleta automática background ----

def _get_collect_settings():
    """Lê settings de coleta do banco. Retorna dict ou None se não configurado."""
    from app.core.database import Setting
    db = SessionLocal()
    try:
        winrm_user = db.query(Setting).filter(Setting.key == "username", Setting.category == "winrm").first()
        winrm_pass = db.query(Setting).filter(Setting.key == "password", Setting.category == "winrm").first()
        winrm_scheme = db.query(Setting).filter(Setting.key == "scheme", Setting.category == "winrm").first()
        winrm_port = db.query(Setting).filter(Setting.key == "port", Setting.category == "winrm").first()
        dns_search = db.query(Setting).filter(Setting.key == "search_domain", Setting.category == "dns").first()
        interval_setting = db.query(Setting).filter(Setting.key == "interval_hours", Setting.category == "schedule").first()
        enabled_setting = db.query(Setting).filter(Setting.key == "enabled", Setting.category == "schedule").first()

        # Verifica se está habilitado
        if enabled_setting and enabled_setting.value.strip().lower() in ("false", "0", "no"):
            return None

        if not winrm_user or not winrm_pass:
            return None

        scheme = winrm_scheme.value if winrm_scheme else "http"
        port = int(winrm_port.value) if winrm_port and winrm_port.value else 5985
        search = dns_search.value.strip() if dns_search and dns_search.value else ""
        interval_h = int(interval_setting.value) if interval_setting and interval_setting.value else 6

        return {
            "username": winrm_user.value,
            "password": winrm_pass.value,
            "scheme": scheme,
            "port": port,
            "search": search,
            "interval_hours": max(1, interval_h),
        }
    except Exception as e:
        print(f"[collect-auto] Erro ao ler settings: {e}")
        return None
    finally:
        db.close()


def _run_auto_collect():
    """Executa coleta automática em todos os hosts ativos."""
    from datetime import datetime
    from app.core.database import HostHardware, HostDisk, HostNetwork, HostLicense, HostSoftware, HostRemoteAccess, ScanHistory, HostPatch, HostPendingUpdate, HostPatchStatus
    from app.api.activity import log_activity
    from app.collector.winrm_collect import collect_host, _make_fqdn, _connect, _run_ps, _safe_json
    from app.collector.winrm_collect import (
        _ps_hardware, _ps_disks, _ps_network,
        _ps_windows_license, _ps_office_license, _ps_software,
        _ps_anydesk, _ps_ultravnc,
        is_ip_address, resolve_ips, select_confirmed_ip, require_host_identity, HostIdentityError,
    )
    from app.core.collect_errors import (
        classify_connect_error, collect_error_secrets, record_collect_error,
        record_identity_error, clear_collect_error, scrub_secrets,
        should_record_connect_error,
    )
    import json as json_mod

    cfg = _get_collect_settings()
    if not cfg:
        return

    db = SessionLocal()
    try:
        active_hosts = db.query(Host).filter(Host.is_legacy == False).all()
        if not active_hosts:
            print("[collect-auto] Nenhum host ativo para coletar")
            return

        now = datetime.utcnow()
        stats = {"collected": 0, "offline": 0, "errors": 0}
        # Issue #7: hosts com falha, para o details do log da rodada (limite 100)
        failures = []

        print(f"[collect-auto] Iniciando coleta de {len(active_hosts)} hosts...")

        for host in active_hosts:
            target = _make_fqdn(host.hostname, cfg.get("search", ""))

            # Host cadastrado só por IP: identidade não confirmável — não conecta, não coleta
            if is_ip_address(host.hostname):
                stats["errors"] += 1
                record_collect_error(host, "identity_ip",
                                     f"Host cadastrado só por IP ({host.hostname}); identidade não confirmável.",
                                     source="auto", requested=host.hostname)
                failures.append({"hostname": host.hostname, "category": "identity_ip"})
                log_activity(db, activity_type="collector_checkin", hostname=host.hostname, host_id=host.id,
                             status="error",
                             message=f"Coleta auto: {host.hostname} — host cadastrado só por IP; "
                                     f"identidade não confirmável. Coleta bloqueada.",
                             details={"requested": host.hostname, "reason": "hostname_is_ip"},
                             source="system")
                db.commit()
                continue

            try:
                session = _connect(target, cfg, operation_timeout_sec=15, read_timeout_sec=20)
                # Teste rápido com timeout curto
                test = session.run_ps("Write-Output 'OK'")
                if test.status_code != 0:
                    raise RuntimeError("WinRM não respondeu")
                # Identidade: mesma sessão, antes de qualquer coleta
                require_host_identity(session, host.hostname, target)
            except HostIdentityError as e:
                stats["errors"] += 1
                record_identity_error(host, e, source="auto")
                failures.append({"hostname": host.hostname, "category": getattr(e, "category", None) or "identity_mismatch"})
                log_activity(db, activity_type="collector_checkin", hostname=host.hostname, host_id=host.id,
                             status="error",
                             message=f"Coleta auto: {str(e)}",
                             details={"requested": host.hostname, "reason": "identity_not_confirmed"},
                             source="system")
                db.commit()
                continue
            except Exception as e:
                # Issue #7: falha de conexão/autenticação em host que responde vira
                # erro de coleta com categoria; host sem resposta segue offline.
                category = classify_connect_error(e)
                scrubbed = scrub_secrets(str(e), collect_error_secrets(db))
                # Host que respondeu: conexão recusada / credencial negada, ou ping
                # ao vivo agora (o ping_status do sweep pode estar velho). Timeout,
                # DNS e erro inesperado em host sem ping = continua offline (host sem
                # ping não grava last_collect_error).
                if not should_record_connect_error(category, target):
                    stats["offline"] += 1
                    log_activity(db, activity_type="collector_checkin", hostname=host.hostname, host_id=host.id,
                                 status="offline", message=f"Coleta auto: {host.hostname} offline — {scrubbed[:80]}", source="system")
                    continue
                stats["errors"] += 1
                record_collect_error(host, category, scrubbed, source="auto")
                failures.append({"hostname": host.hostname, "category": category})
                log_activity(db, activity_type="collector_checkin", hostname=host.hostname, host_id=host.id,
                             status="error",
                             message=f"Coleta auto: {host.hostname} — falha de conexão WinRM ({category}) — {scrubbed[:80]}",
                             details={"requested": host.hostname, "reason": category},
                             source="system")
                db.commit()
                continue

            # Atualiza status do host
            host_obj = db.query(Host).filter(Host.id == host.id).first()
            host_obj.status = "online"
            host_obj.so_type = "windows"
            host_obj.last_seen = now
            host_obj.updated_at = now
            if host_obj.is_legacy:
                host_obj.is_legacy = False
                host_obj.legacy_since = None
            db.commit()

            host_id_val = host.id
            total_success = 0
            total_fail = 0
            # Issue #7: falhas depois da conexão (comandos de inventário) são
            # registradas no fim do host — o erro só é limpo se a coleta inteira
            # terminar bem.
            failed_steps = []
            first_error = None

            # HARDWARE
            try:
                raw = _run_ps(session, _ps_hardware())
                hw = _safe_json(raw, "hardware")
                if hw:
                    existing = db.query(HostHardware).filter(HostHardware.host_id == host_id_val).first()
                    hw_data = {
                        "manufacturer": hw.get("manufacturer"), "model": hw.get("model"),
                        "serial": hw.get("serial"), "cpu": hw.get("cpu"),
                        "ram_gb": hw.get("ram_gb"), "bios_version": hw.get("bios_version"),
                        "last_boot": hw.get("last_boot"), "last_user": hw.get("last_user"),
                        "updated_at": now,
                    }
                    if existing:
                        for k, v in hw_data.items():
                            setattr(existing, k, v)
                    else:
                        db.add(HostHardware(host_id=host_id_val, **hw_data))
                    db.commit()
                    total_success += 1
            except Exception as e:
                failed_steps.append("hardware")
                first_error = first_error or e
                total_fail += 1

            # DISCOS
            try:
                raw = _run_ps(session, _ps_disks())
                parsed = _safe_json(raw, "disks")
                disks = parsed if isinstance(parsed, list) else [parsed] if parsed else []
                db.query(HostDisk).filter(HostDisk.host_id == host_id_val).delete()
                for d in disks:
                    db.add(HostDisk(host_id=host_id_val, drive=d.get("drive"), total_gb=d.get("total_gb"),
                                    free_gb=d.get("free_gb"), filesystem=d.get("filesystem"), updated_at=now))
                db.commit()
                total_success += 1
            except Exception as e:
                failed_steps.append("disks")
                first_error = first_error or e
                total_fail += 1

            # REDE
            network = []  # IPs que a própria máquina informou (sessão validada)
            try:
                raw = _run_ps(session, _ps_network())
                parsed = _safe_json(raw, "network")
                network = parsed if isinstance(parsed, list) else [parsed] if parsed else []
                db.query(HostNetwork).filter(HostNetwork.host_id == host_id_val).delete()
                for n in network:
                    db.add(HostNetwork(host_id=host_id_val, ip=n.get("ip"), mac=n.get("mac"),
                                       gateway=n.get("gateway"), dns=n.get("dns"),
                                       adapter_name=n.get("adapter_name"), updated_at=now))
                db.commit()
                total_success += 1
            except Exception as e:
                db.rollback()
                failed_steps.append("network")
                first_error = first_error or e
                total_fail += 1

            # IP CONFIRMADO — a resolução DNS sozinha não confirma o destino da
            # conexão validada: considera todos os candidatos, mas grava só entre os IPs
            # que a própria máquina informou na coleta (sessão validada).
            try:
                resolved_now = select_confirmed_ip(resolve_ips(target), network)
                if resolved_now:
                    host_obj.ip_address = resolved_now
                    host_obj.ip_updated_at = now
                    db.commit()
            except Exception:
                db.rollback()

            # LICENÇAS
            try:
                licenses = []
                license_failures = []
                for ps_func, label in [(_ps_windows_license, "windows"), (_ps_office_license, "office")]:
                    try:
                        raw = _run_ps(session, ps_func())
                        parsed = _safe_json(raw, f"license-{label}")
                        if parsed:
                            if isinstance(parsed, list):
                                licenses.extend(parsed)
                            else:
                                licenses.append(parsed)
                    except Exception as e:
                        license_failures.append(label)
                        first_error = first_error or e
                db.query(HostLicense).filter(HostLicense.host_id == host_id_val).delete()
                for lic in licenses:
                    db.add(HostLicense(host_id=host_id_val, product=lic.get("product", "windows"),
                                       edition=lic.get("edition"), version=lic.get("version"),
                                       channel=lic.get("channel"), license_status=lic.get("license_status"),
                                       partial_product_key=lic.get("partial_product_key"),
                                       oem_key_found=lic.get("oem_key_found"),
                                       click_to_run=lic.get("click_to_run"),
                                       detection_method=lic.get("detection_method"), updated_at=now))
                db.commit()
                if license_failures:
                    failed_steps.append("licenses")
                    total_fail += 1
                else:
                    total_success += 1
            except Exception as e:
                failed_steps.append("licenses")
                first_error = first_error or e
                total_fail += 1

            # SOFTWARE
            try:
                raw = _run_ps(session, _ps_software())
                parsed = _safe_json(raw, "software")
                software = parsed if isinstance(parsed, list) else [parsed] if parsed else []
                db.query(HostSoftware).filter(HostSoftware.host_id == host_id_val).delete()
                for sw in software:
                    db.add(HostSoftware(host_id=host_id_val, name=sw.get("name"), version=sw.get("version"),
                                        publisher=sw.get("publisher"), install_date=sw.get("install_date"),
                                        install_location=sw.get("install_location"), updated_at=now))
                db.commit()
                total_success += 1
            except Exception as e:
                failed_steps.append("software")
                first_error = first_error or e
                total_fail += 1

            # PATCHES (KBs + updates pendentes)
            try:
                from app.collector.winrm_collect import scan_host_patches
                from app.core.patch_updates import normalize_update_type, compute_pending_counts
                patches = scan_host_patches(host.hostname, cfg)
                hotfixes = patches.get("hotfixes", [])
                pending = patches.get("pending", [])
                st = patches.get("status", {})
                counts = compute_pending_counts(
                    (normalize_update_type(p.get("type")), p.get("severity")) for p in pending
                )
                critical = counts["critical_pending"]
                db.query(HostPatch).filter(HostPatch.host_id == host_id_val).delete()
                for p in hotfixes:
                    db.add(HostPatch(host_id=host_id_val, kb=p.get("kb"), description=p.get("description"), installed_on=p.get("installed_on"), updated_at=now))
                db.query(HostPendingUpdate).filter(HostPendingUpdate.host_id == host_id_val).delete()
                for p in pending:
                    db.add(HostPendingUpdate(
                        host_id=host_id_val, kb=p.get("kb"), title=p.get("title"),
                        severity=p.get("severity"), reboot_required=bool(p.get("reboot")),
                        update_type=normalize_update_type(p.get("type")), updated_at=now,
                    ))
                existing_ps = db.query(HostPatchStatus).filter(HostPatchStatus.host_id == host_id_val).first()
                ps_values = {
                    "os_edition": st.get("os_edition"), "display_version": st.get("display_version"),
                    "build": st.get("build"), "wu_last_success": st.get("wu_last_success"),
                    "pending_count": counts["pending_count"],
                    "driver_pending_count": counts["driver_pending_count"],
                    "critical_pending": critical,
                    "last_error": st.get("last_error"), "last_scan": now, "updated_at": now,
                }
                if existing_ps:
                    for k, v in ps_values.items():
                        setattr(existing_ps, k, v)
                else:
                    db.add(HostPatchStatus(host_id=host_id_val, **ps_values))
                db.commit()
                total_success += 1
            except Exception as e:
                failed_steps.append("patches")
                first_error = first_error or e
                total_fail += 1

            # ACESSO REMOTO
            try:
                ra_data = {"anydesk_id": None, "anydesk_alias": "", "anydesk_version": "",
                           "ultravnc_installed": False, "ultravnc_port": None, "ultravnc_version": "", "updated_at": now}
                try:
                    raw = _run_ps(session, _ps_anydesk())
                    ad = _safe_json(raw, "anydesk")
                    if ad:
                        ra_data["anydesk_id"] = ad.get("anydesk_id")
                        ra_data["anydesk_alias"] = ad.get("anydesk_alias", "")
                        ra_data["anydesk_version"] = ad.get("anydesk_version", "")
                except Exception:
                    pass
                try:
                    raw = _run_ps(session, _ps_ultravnc())
                    uv = _safe_json(raw, "ultravnc")
                    if uv:
                        ra_data["ultravnc_installed"] = uv.get("installed", False)
                        ra_data["ultravnc_port"] = uv.get("port")
                        ra_data["ultravnc_version"] = uv.get("version", "")
                except Exception:
                    pass
                existing_ra = db.query(HostRemoteAccess).filter(HostRemoteAccess.host_id == host_id_val).first()
                if existing_ra:
                    for k, v in ra_data.items():
                        setattr(existing_ra, k, v)
                else:
                    db.add(HostRemoteAccess(host_id=host_id_val, **ra_data))
                db.commit()
                total_success += 1
            except Exception as e:
                failed_steps.append("remote_access")
                first_error = first_error or e
                total_fail += 1

            # Scan history
            db.add(ScanHistory(host_id=host_id_val, hostname=host.hostname, status="success",
                               started_at=now, finished_at=datetime.utcnow()))

            log_activity(db, activity_type="collector_checkin", hostname=host.hostname, host_id=host_id_val,
                         status="success" if total_fail == 0 else "partial",
                         message=f"Coleta auto: {host.hostname} — {total_success} OK, {total_fail} falha(s)",
                         details={"success": total_success, "fail": total_fail},
                         source="system")
            if total_fail == 0:
                # Coleta inteira concluída — limpa erro anterior (issue #7)
                clear_collect_error(host_obj)
                stats["collected"] += 1
            else:
                # Conectou mas a coleta falhou no meio: grava o motivo e conta
                # como erro do host, sem entrar em "coletados" (issue #7)
                msg = (f"Falha na coleta após conectar: {total_fail} bloco(s) falharam "
                       f"({', '.join(failed_steps)}): {first_error or ''}")
                category = classify_connect_error(first_error)
                record_collect_error(host_obj, category,
                                     scrub_secrets(msg, collect_error_secrets(db)), source="auto")
                failures.append({"hostname": host.hostname, "category": category})
                stats["errors"] += 1
            db.commit()

        # Log geral da rodada — totais + lista dos hosts com falha (issue #7)
        msg = f"Coleta automática concluída: {stats['collected']} coletados, {stats['offline']} offline, {stats['errors']} erros"
        details = dict(stats)
        if failures:
            details["failures"] = failures[:100]
            if len(failures) > 100:
                details["failures_omitted"] = len(failures) - 100
        log_activity(db, activity_type="collector_checkin", status="success", message=msg,
                     details=details, source="system")
        db.commit()
        print(f"[collect-auto] {msg}")

    except Exception as e:
        print(f"[collect-auto] Erro geral: {e}")
        try:
            log_activity(db, activity_type="collector_checkin", status="error",
                         message=f"Coleta automática falhou: {str(e)[:200]}", source="system")
            db.commit()
        except Exception:
            pass
    finally:
        db.close()


def _run_auto_network_discovery():
    """Executa network discovery automático e importa novos hosts."""
    import json as json_mod
    import socket
    import ipaddress
    from concurrent.futures import ThreadPoolExecutor, as_completed
    from app.core.database import Host, HostNetwork, Setting
    from app.api.activity import log_activity

    db = SessionLocal()
    try:
        # Lê configs
        settings = {}
        for r in db.query(Setting).all():
            settings[f"{r.category}.{r.key}"] = r.value

        subnets_raw = settings.get("network.subnets", "[]")
        ssh_port = int(settings.get("network.ssh_port", "22"))
        timeout = float(settings.get("network.timeout", "2"))
        max_workers = int(settings.get("network.max_workers", "100"))
        exclude_raw = settings.get("network.exclude_ips", "[]")
        auto_import = settings.get("network.auto_import", "true").strip().lower() in ("true", "1", "yes")

        try:
            subnets = json_mod.loads(subnets_raw) if subnets_raw else []
        except Exception:
            subnets = []
        try:
            exclude_ips = set(json_mod.loads(exclude_raw)) if exclude_raw else set()
        except Exception:
            exclude_ips = set()

        if not subnets:
            return  # Sem sub-redes configuradas, pula silenciosamente

        # Gera IPs
        all_ips = []
        for subnet in subnets:
            try:
                network = ipaddress.ip_network(subnet.strip(), strict=False)
                for ip in network.hosts():
                    ip_str = str(ip)
                    if ip_str not in exclude_ips:
                        all_ips.append(ip_str)
            except ValueError:
                continue

        if not all_ips:
            return

        print(f"[net-discovery-auto] Escaneando {len(all_ips)} IPs em {len(subnets)} sub-rede(s)...")

        # Funções auxiliares inline
        def grab_banner(ip, port=ssh_port, tout=timeout):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(tout)
                sock.connect((ip, port))
                banner = sock.recv(256).decode("utf-8", errors="ignore").strip()
                sock.close()
                return banner if banner else None
            except (socket.timeout, socket.error, ConnectionRefusedError, OSError):
                return None

        def resolve_hostname(ip):
            try:
                hostname, _, _ = socket.gethostbyaddr(ip)
                return hostname.split(".")[0].upper()
            except (socket.herror, socket.gaierror, OSError):
                return None

        # Scan paralelo
        found = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            futures = {}
            for ip in all_ips:
                futures[executor.submit(grab_banner, ip)] = ip
            for future in as_completed(futures):
                try:
                    banner = future.result()
                    if banner:
                        ip = futures[future]
                        hostname = resolve_hostname(ip)
                        found.append({"ip": ip, "hostname": hostname, "ssh_banner": banner})
                except Exception:
                    pass

        # Verifica quais já existem
        existing_hostnames = {h.hostname.upper() for h in db.query(Host).all()}
        existing_ips = set()
        ip_owner = {}  # ip -> hostname do host que já tem esse IP registrado
        hosts_by_id = {h.id: h.hostname for h in db.query(Host).all()}
        for r in db.query(HostNetwork.ip, HostNetwork.host_id).filter(HostNetwork.ip.isnot(None)).all():
            if r.ip:
                existing_ips.add(r.ip)
                if r.ip not in ip_owner:
                    ip_owner[r.ip] = hosts_by_id.get(r.host_id)

        new_hosts = []
        ip_conflicts = []  # IP já registrado em outro host, mas com hostname resolvido diferente
        for h in found:
            hostname = h.get("hostname") or ""
            ip = h["ip"]
            if hostname.upper() in existing_hostnames:
                continue
            if ip in existing_ips:
                # IP de outro host com hostname diferente: possível máquina nova no IP
                # de um host antigo (DNS/rede mudou). Não descarta em silêncio: registra
                # e, se tem nome resolvido, cria o host novo (abaixo).
                ip_conflicts.append({
                    "ip": ip,
                    "resolved_hostname": hostname,
                    "existing_host": ip_owner.get(ip),
                })
                if hostname:
                    new_hosts.append(h)
                continue
            new_hosts.append(h)

        print(f"[net-discovery-auto] {len(found)} hosts com SSH, {len(new_hosts)} novos, {len(ip_conflicts)} conflito(s) de IP")

        # Conflitos de IP não são descartados em silêncio — registra cada um na atividade
        for c in ip_conflicts:
            resolved = c.get("resolved_hostname") or "sem hostname resolvido"
            log_activity(db,
                activity_type="discovery_run",
                hostname=c.get("existing_host"),
                status="warning",
                message=(f"Network Discovery auto: IP {c['ip']} já registrado para "
                         f"{c.get('existing_host') or 'outro host'}, mas o hostname resolvido é "
                         f"{resolved} — possível máquina nova no IP de um host antigo"),
                details=c,
                source="system",
            )
        if ip_conflicts:
            db.commit()

        # Auto-importa se habilitado
        if auto_import and new_hosts:
            now = datetime.utcnow()
            imported = 0
            for h in new_hosts:
                hostname = (h.get("hostname") or h["ip"]).strip().upper()
                if not hostname:
                    continue
                existing = db.query(Host).filter(Host.hostname == hostname).first()
                if existing:
                    continue
                host = Host(hostname=hostname, status="unknown", so_type="linux", last_seen=None)
                db.add(host)
                db.flush()
                if h["ip"]:
                    net = HostNetwork(host_id=host.id, ip=h["ip"], updated_at=now)
                    db.add(net)
                imported += 1
            db.commit()

            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"Network Discovery auto: {len(found)} com SSH, {imported} novos importados",
                details={"total_ssh": len(found), "imported": imported, "scanned": len(all_ips), "auto": True},
                source="system",
            )
            db.commit()
            print(f"[net-discovery-auto] {imported} novos hosts Linux importados")
        elif new_hosts:
            # Só loga se encontrou novos mas não importou
            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"Network Discovery auto: {len(found)} com SSH, {len(new_hosts)} novos (auto-import desabilitado)",
                details={"total_ssh": len(found), "new": len(new_hosts), "scanned": len(all_ips), "auto": True},
                source="system",
            )
            db.commit()
        else:
            # Nenhum novo, log discreto
            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"Network Discovery auto: {len(found)} com SSH, nenhum novo",
                details={"total_ssh": len(found), "new": 0, "scanned": len(all_ips), "auto": True},
                source="system",
            )
            db.commit()

    except Exception as e:
        print(f"[net-discovery-auto] Erro: {e}")
        try:
            from app.api.activity import log_activity
            log_activity(db, activity_type="discovery_run", status="error",
                         message=f"Network Discovery auto falhou: {str(e)[:200]}", source="system")
            db.commit()
        except Exception:
            pass
    finally:
        db.close()


def _run_auto_ad_discovery():
    """Executa AD discovery automático e importa novos hosts."""
    import json as json_mod
    from app.core.database import Host, Setting
    from app.api.activity import log_activity
    from app.core.ad_filter import parse_stale_days, SETTING_KEY_STALE_DAYS
    from app.core.ad_discovery import AD_DEFAULT_SEARCH_FILTER, search_ad_computers

    db = SessionLocal()
    try:
        # Lê configs do AD
        settings = {}
        for r in db.query(Setting).all():
            settings[f"{r.category}.{r.key}"] = r.value

        server = settings.get("ad.server", "")
        bind_dn = settings.get("ad.bind_dn", "")
        password = settings.get("ad.password", "")
        base_dn = settings.get("ad.base_dn", "")
        search_filter = settings.get("ad.search_filter", AD_DEFAULT_SEARCH_FILTER)
        ou_list_raw = settings.get("ad.ou_list", "[]")
        auto_import = settings.get("ad.auto_import", "true").strip().lower() in ("true", "1", "yes")
        # Mesmo filtro de contas desativadas/obsoletas da descoberta manual (issue #10)
        stale_days = parse_stale_days(settings.get(f"ad.{SETTING_KEY_STALE_DAYS}"))

        try:
            ou_list = json_mod.loads(ou_list_raw) if ou_list_raw else []
        except Exception:
            ou_list = []

        if not all([server, bind_dn, password, base_dn]):
            return  # AD não configurado, pula silenciosamente

        # Importa ldap3
        try:
            from ldap3 import Server, Connection, ALL
        except ImportError:
            print("[ad-discovery-auto] Biblioteca ldap3 não instalada")
            return

        print(f"[ad-discovery-auto] Consultando AD ({server})...")

        # Conecta
        try:
            srv = Server(server, get_info=ALL, connect_timeout=10)
            conn = Connection(srv, user=bind_dn, password=password, auto_bind=True, read_only=True)
        except Exception as e:
            print(f"[ad-discovery-auto] Falha ao conectar ao AD: {e}")
            return

        # Busca computadores (já filtrados: contas desativadas/obsoletas ignoradas)
        search_bases = ou_list if ou_list else [base_dn]
        unique, skipped = search_ad_computers(
            conn, search_bases, search_filter, stale_days
        )

        conn.unbind()

        # Verifica quais já existem
        existing = {h.hostname.upper() for h in db.query(Host).all()}
        new_hosts = [h for h in unique if h["hostname"] not in existing]

        skipped_count = len(skipped["items"])
        skipped_msg = ""
        if skipped_count:
            skipped_msg = (
                f", {skipped_count} ignorada(s)"
                f" ({skipped['disabled']} desativada(s), {skipped['stale']} sem logon há mais de {stale_days} dias)"
            )

        print(f"[ad-discovery-auto] {len(unique)} computadores no AD, {len(new_hosts)} novos{skipped_msg}")

        # Auto-importa se habilitado
        if auto_import and new_hosts:
            imported = 0
            for h in new_hosts:
                hn = h["hostname"].strip().upper()
                if not hn:
                    continue
                if db.query(Host).filter(Host.hostname == hn).first():
                    continue
                host = Host(hostname=hn, status="unknown", so_type="unknown", last_seen=None)
                db.add(host)
                imported += 1
            db.commit()

            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"AD Discovery auto: {len(unique)} no AD, {imported} novos importados{skipped_msg}",
                details={"total": len(unique), "imported": imported, "new": len(new_hosts), "auto": True, "source": "ad",
                         "skipped": skipped_count, "skipped_disabled": skipped["disabled"],
                         "skipped_stale": skipped["stale"], "stale_days": stale_days},
                source="system",
            )
            db.commit()
            print(f"[ad-discovery-auto] {imported} novos hosts importados")
        elif new_hosts:
            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"AD Discovery auto: {len(unique)} no AD, {len(new_hosts)} novos (auto-import desabilitado){skipped_msg}",
                details={"total": len(unique), "new": len(new_hosts), "auto": True, "source": "ad",
                         "skipped": skipped_count, "skipped_disabled": skipped["disabled"],
                         "skipped_stale": skipped["stale"], "stale_days": stale_days},
                source="system",
            )
            db.commit()
        else:
            log_activity(db,
                activity_type="discovery_run",
                status="success",
                message=f"AD Discovery auto: {len(unique)} no AD, nenhum novo{skipped_msg}",
                details={"total": len(unique), "new": 0, "auto": True, "source": "ad",
                         "skipped": skipped_count, "skipped_disabled": skipped["disabled"],
                         "skipped_stale": skipped["stale"], "stale_days": stale_days},
                source="system",
            )
            db.commit()

    except Exception as e:
        print(f"[ad-discovery-auto] Erro: {e}")
        try:
            from app.api.activity import log_activity
            log_activity(db, activity_type="discovery_run", status="error",
                         message=f"AD Discovery auto falhou: {str(e)[:200]}", source="system")
            db.commit()
        except Exception:
            pass
    finally:
        db.close()


async def _ad_discovery_loop():
    """Background task: AD discovery automático 1x a cada 3 dias."""
    global _next_ad_discovery_at

    _next_ad_discovery_at = datetime.utcnow() + timedelta(seconds=AD_DISCOVERY_STARTUP_DELAY)
    await asyncio.sleep(AD_DISCOVERY_STARTUP_DELAY)

    while True:
        try:
            # Verifica se AD está configurado
            db = SessionLocal()
            try:
                from app.core.database import Setting
                server = db.query(Setting).filter(Setting.key == "server", Setting.category == "ad").first()
                if not server or not server.value or not server.value.strip():
                    print("[ad-discovery-auto] AD não configurado. Pulando.")
                    _next_ad_discovery_at = datetime.utcnow() + timedelta(seconds=AD_DISCOVERY_INTERVAL)
                    await asyncio.sleep(AD_DISCOVERY_INTERVAL)
                    continue
            finally:
                db.close()

            await asyncio.wait_for(
                asyncio.to_thread(_run_auto_ad_discovery),
                timeout=600  # 10 min max
            )
        except asyncio.TimeoutError:
            print("[ad-discovery-auto] Timeout (10min) — scan abortado")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[ad-discovery-auto] Erro no loop: {e}")

        _next_ad_discovery_at = datetime.utcnow() + timedelta(seconds=AD_DISCOVERY_INTERVAL)
        await asyncio.sleep(AD_DISCOVERY_INTERVAL)


async def _net_discovery_loop():
    """Background task: network discovery automático 1x por dia."""
    global _next_net_discovery_at

    _next_net_discovery_at = datetime.utcnow() + timedelta(seconds=NET_DISCOVERY_STARTUP_DELAY)
    await asyncio.sleep(NET_DISCOVERY_STARTUP_DELAY)

    while True:
        try:
            # Verifica se tem sub-redes configuradas
            db = SessionLocal()
            try:
                from app.core.database import Setting
                subnets_setting = db.query(Setting).filter(Setting.key == "subnets", Setting.category == "network").first()
                if not subnets_setting or not subnets_setting.value or subnets_setting.value.strip() in ("[]", ""):
                    print("[net-discovery-auto] Sem sub-redes configuradas. Pulando.")
                    _next_net_discovery_at = datetime.utcnow() + timedelta(seconds=NET_DISCOVERY_INTERVAL)
                    await asyncio.sleep(NET_DISCOVERY_INTERVAL)
                    continue
            finally:
                db.close()

            await asyncio.wait_for(
                asyncio.to_thread(_run_auto_network_discovery),
                timeout=1800  # 30 min max
            )
        except asyncio.TimeoutError:
            print("[net-discovery-auto] Timeout (30min) — scan abortado")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[net-discovery-auto] Erro no loop: {e}")

        _next_net_discovery_at = datetime.utcnow() + timedelta(seconds=NET_DISCOVERY_INTERVAL)
        await asyncio.sleep(NET_DISCOVERY_INTERVAL)


async def _collect_loop():
    """Background task: coleta automática de dados via WinRM."""
    global _last_collect_log, _next_collect_at
    # Espera um pouco antes da primeira coleta (deixa o sistema estabilizar)
    _next_collect_at = datetime.utcnow() + timedelta(seconds=COLLECT_STARTUP_DELAY)
    await asyncio.sleep(COLLECT_STARTUP_DELAY)

    while True:
        try:
            # Lê intervalo do banco
            cfg = _get_collect_settings()
            interval = cfg["interval_hours"] * 3600 if cfg else COLLECT_INTERVAL

            # Executa coleta se tiver credenciais — RODA EM THREAD POOL
            # Timeout total: 2 minutos por host, máximo 3 horas para tudo
            if cfg:
                try:
                    await asyncio.wait_for(
                        asyncio.to_thread(_run_auto_collect),
                        timeout=10800  # 3 horas max
                    )
                except asyncio.TimeoutError:
                    print("[collect-auto] Timeout geral (3h) — coleta abortada")
            else:
                print("[collect-auto] Credenciais WinRM não configuradas. Pulando coleta automática.")

            _next_collect_at = datetime.utcnow() + timedelta(seconds=interval)
            await asyncio.sleep(interval)
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[collect-auto] Erro no loop: {e}")
            _next_collect_at = datetime.utcnow() + timedelta(seconds=300)
            await asyncio.sleep(300)  # tenta de novo em 5min


async def _vuln_sync_loop():
    """Background task: sync CVE↔KB (MSRC) 1x por dia."""
    from app.services import nvd_sync

    await asyncio.sleep(VULN_SYNC_STARTUP_DELAY)
    while True:
        try:
            def _step(msg):
                print(f"[vuln-sync] {msg}")

            await asyncio.wait_for(
                asyncio.to_thread(nvd_sync.sync_cves, 24, _step, 60),
                timeout=3600  # 1h max
            )
        except asyncio.TimeoutError:
            print("[vuln-sync] Timeout (1h) — sync abortado")
        except asyncio.CancelledError:
            break
        except Exception as e:
            print(f"[vuln-sync] Erro: {e}")
        await asyncio.sleep(VULN_SYNC_INTERVAL)


# ---- Lifespan ----

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Cria tabelas, faz seed do admin, aplica DNS e inicia tasks de background."""
    Base.metadata.create_all(bind=engine)
    _migrate_db()
    _seed_admin()
    _apply_dns_from_db()

    # Inicia background ping task
    global _ping_task, _collect_task, _net_discovery_task, _ad_discovery_task, _vuln_sync_task
    _ping_task = asyncio.create_task(_ping_loop())
    print(f"[ping-sweep] Iniciado — intervalo: {PING_INTERVAL}s")

    # Inicia background collect task
    _collect_task = asyncio.create_task(_collect_loop())
    print(f"[collect-auto] Iniciado — intervalo padrão: {COLLECT_INTERVAL}s")

    # Inicia background network discovery task
    _net_discovery_task = asyncio.create_task(_net_discovery_loop())
    print(f"[net-discovery-auto] Iniciado — intervalo: {NET_DISCOVERY_INTERVAL}s (1x por dia)")

    # Inicia background AD discovery task
    _ad_discovery_task = asyncio.create_task(_ad_discovery_loop())
    print(f"[ad-discovery-auto] Iniciado — intervalo: {AD_DISCOVERY_INTERVAL}s (1x a cada 3 dias)")

    # Inicia background vuln sync task
    _vuln_sync_task = asyncio.create_task(_vuln_sync_loop())
    print(f"[vuln-sync] Iniciado — intervalo: {VULN_SYNC_INTERVAL}s (1x por dia)")

    yield

    # Cancela tasks ao desligar
    if _ping_task:
        _ping_task.cancel()
    if _collect_task:
        _collect_task.cancel()
    if _net_discovery_task:
        _net_discovery_task.cancel()
    if _ad_discovery_task:
        _ad_discovery_task.cancel()
    if _vuln_sync_task:
        _vuln_sync_task.cancel()


_SAFE_ENUM_VALUE = re.compile(r"[A-Za-z0-9_]+")


def _enum_add_value_ddl(table, column_name, column_info, new_value):
    """DDL para acrescentar `new_value` no FIM do ENUM de uma coluna, preservando
    a lista e a ordem atuais (inclusive valores desconhecidos). Issue #8.

    `column_info` é o dict de sqlalchemy.inspect().get_columns(). Retorna None
    quando não há o que fazer (valor já existe) ou quando não é seguro migrar
    (algum valor fora de [A-Za-z0-9_], que não dá para interpolar com segurança).
    """
    info = column_info or {}
    enums = list(getattr(info.get('type'), 'enums', None) or [])
    if not enums or new_value in enums:
        return None
    if not _SAFE_ENUM_VALUE.fullmatch(str(new_value or "")):
        return None
    if not all(_SAFE_ENUM_VALUE.fullmatch(v or "") for v in enums):
        return None
    values = ", ".join("'" + v + "'" for v in enums + [new_value])
    null_sql = "NULL" if info.get('nullable') else "NOT NULL"
    default = info.get('default')
    default_sql = ""
    if isinstance(default, str):
        default = default.strip("'")
        if _SAFE_ENUM_VALUE.fullmatch(default):
            default_sql = f" DEFAULT '{default}'"
    return f"ALTER TABLE {table} MODIFY COLUMN {column_name} ENUM({values}) {null_sql}{default_sql}"


def _migrate_db():
    """Aplica migrations pendentes (ALTER TABLE para novas colunas)."""
    import sqlalchemy

    conn = engine.connect()
    try:
        inspector = sqlalchemy.inspect(engine)
        columns = [col['name'] for col in inspector.get_columns('hosts')]

        if 'ping_status' not in columns:
            conn.execute(sqlalchemy.text(
                "ALTER TABLE hosts ADD COLUMN ping_status VARCHAR(20) DEFAULT 'unknown'"
            ))
            print("[migration] Adicionado ping_status na tabela hosts")

        if 'last_ping' not in columns:
            conn.execute(sqlalchemy.text(
                "ALTER TABLE hosts ADD COLUMN last_ping DATETIME DEFAULT NULL"
            ))
            print("[migration] Adicionado last_ping na tabela hosts")

        if 'so_type' not in columns:
            conn.execute(sqlalchemy.text(
                "ALTER TABLE hosts ADD COLUMN so_type ENUM('windows','linux','unknown') DEFAULT 'unknown'"
            ))
            print("[migration] Adicionado so_type na tabela hosts")

        # IP confirmado na coleta + o que o DNS diz (issue #2) — colunas aditivas
        for col, ddl in [
            ("ip_address", "VARCHAR(45) DEFAULT NULL"),
            ("ip_updated_at", "DATETIME DEFAULT NULL"),
            ("dns_ip", "VARCHAR(45) DEFAULT NULL"),
            ("dns_checked_at", "DATETIME DEFAULT NULL"),
        ]:
            if col not in columns:
                conn.execute(sqlalchemy.text(
                    f"ALTER TABLE hosts ADD COLUMN {col} {ddl}"
                ))
                print(f"[migration] Adicionado {col} na tabela hosts")

        # Motivo da última falha de coleta por host (issue #7) — aditivas;
        # JSON simples com categoria + detalhes (ver app/core/collect_errors.py)
        for col, ddl in [
            ("last_collect_error", "TEXT DEFAULT NULL"),
            ("last_collect_error_at", "DATETIME DEFAULT NULL"),
        ]:
            if col not in columns:
                conn.execute(sqlalchemy.text(
                    f"ALTER TABLE hosts ADD COLUMN {col} {ddl}"
                ))
                print(f"[migration] Adicionado {col} na tabela hosts")

        conn.commit()
    except Exception as e:
        print(f"[migration] Erro: {e}")
    finally:
        conn.close()

    # Alarga coluna drive de host_disks para suportar paths Linux
    try:
        inspector = sqlalchemy.inspect(engine)
        disk_cols = {col['name']: col['type'] for col in inspector.get_columns('host_disks')}
        drive_type = disk_cols.get('drive')
        if drive_type and hasattr(drive_type, 'length') and (drive_type.length or 0) < 50:
            conn = engine.connect()
            conn.execute(sqlalchemy.text(
                "ALTER TABLE host_disks MODIFY COLUMN drive VARCHAR(50)"
            ))
            conn.commit()
            conn.close()
            print("[migration] Alargado coluna drive de host_disks para VARCHAR(50)")
    except Exception as e:
        print(f"[migration] Erro ao alargar drive: {e}")

    # Issue #1 — tipo do update pendente (IUpdate.Type) + contagem separada de
    # drivers. Colunas aditivas, nula/com default: registros antigos ficam com
    # tipo desconhecido (NULL) e nunca são apagados. Idempotente.
    try:
        inspector = sqlalchemy.inspect(engine)
        tables = set(inspector.get_table_names())
        if 'host_pending_updates' in tables:
            pending_cols = {col['name'] for col in inspector.get_columns('host_pending_updates')}
            if 'update_type' not in pending_cols:
                conn = engine.connect()
                try:
                    conn.execute(sqlalchemy.text(
                        "ALTER TABLE host_pending_updates ADD COLUMN update_type SMALLINT DEFAULT NULL"
                    ))
                    conn.commit()
                    print("[migration] Adicionado update_type na tabela host_pending_updates")
                finally:
                    conn.close()
        if 'host_patch_status' in tables:
            status_cols = {col['name'] for col in inspector.get_columns('host_patch_status')}
            if 'driver_pending_count' not in status_cols:
                conn = engine.connect()
                try:
                    conn.execute(sqlalchemy.text(
                        "ALTER TABLE host_patch_status ADD COLUMN driver_pending_count INT DEFAULT 0"
                    ))
                    conn.commit()
                    print("[migration] Adicionado driver_pending_count na tabela host_patch_status")
                finally:
                    conn.close()
    except Exception as e:
        print(f"[migration] Erro ao migrar patches (issue #1): {e}")

    # Cria tabela host_distro se não existir
    try:
        tables = sqlalchemy.inspect(engine).get_table_names()
        if 'host_distro' not in tables:
            HostDistro.__table__.create(bind=engine, checkfirst=True)
            print("[migration] Tabela host_distro criada")
    except Exception as e:
        print(f"[migration] Erro ao criar host_distro: {e}")

    # Issue #8 — novo tipo de atividade (ações WinRM abortadas por identidade não
    # confirmada). Acrescenta SÓ o novo valor no fim do ENUM, preservando lista e
    # ordem atuais (inclusive valores desconhecidos); aditivo e idempotente. Se
    # não der para migrar, as rotas degradam para o tipo da ação (_log_identity_abort).
    try:
        inspector = sqlalchemy.inspect(engine)
        if 'activity_log' in set(inspector.get_table_names()):
            col = next((c for c in inspector.get_columns('activity_log')
                        if c['name'] == 'activity_type'), None)
            ddl = _enum_add_value_ddl('activity_log', 'activity_type', col, 'identity_not_confirmed')
            if ddl:
                conn = engine.connect()
                try:
                    conn.execute(sqlalchemy.text(ddl))
                    conn.commit()
                    print("[migration] Adicionado identity_not_confirmed em activity_log.activity_type")
                finally:
                    conn.close()
            elif col is not None:
                enums = list(getattr(col['type'], 'enums', None) or [])
                if enums and 'identity_not_confirmed' not in enums:
                    print("[migration] activity_log.activity_type com valores fora do padrão — "
                          "novo tipo não adicionado; a atividade degrada para o tipo da ação")
    except Exception as e:
        print(f"[migration] Erro ao migrar activity_log (issue #8): {e}")

    # Issue #11 — limpeza de órfãos deixados por exclusões antigas de host nas
    # tabelas de patches/updates/status/distro (não têm FK). Só essas 4 tabelas;
    # activity_log é auditoria e nunca é tocado. Idempotente e tolera tabela
    # ausente (banco novo).
    try:
        tables = set(sqlalchemy.inspect(engine).get_table_names())
        if 'hosts' in tables:
            for table in ('host_patches', 'host_pending_updates', 'host_patch_status', 'host_distro'):
                if table not in tables:
                    continue
                conn = engine.connect()
                try:
                    result = conn.execute(sqlalchemy.text(
                        f"DELETE FROM {table} WHERE host_id NOT IN (SELECT id FROM hosts)"
                    ))
                    conn.commit()
                    if result.rowcount:
                        print(f"[migration] Removidos {result.rowcount} órfão(s) de {table}")
                finally:
                    conn.close()
    except Exception as e:
        print(f"[migration] Erro ao limpar órfãos de patches (issue #11): {e}")


def _seed_admin():
    db = SessionLocal()
    try:
        exists = db.query(User).filter(User.email == settings.ADMIN_EMAIL).first()
        if not exists:
            admin = User(
                name="Administrador",
                email=settings.ADMIN_EMAIL,
                password=hash_password(settings.ADMIN_PASSWORD),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            db.commit()
            print(f"[seed] Admin criado: {settings.ADMIN_EMAIL}")

        # Garante settings de schedule padrão
        from app.core.database import Setting
        sched_enabled = db.query(Setting).filter(Setting.key == "enabled", Setting.category == "schedule").first()
        if not sched_enabled:
            db.add(Setting(key="enabled", value="true", category="schedule"))
        sched_interval = db.query(Setting).filter(Setting.key == "interval_hours", Setting.category == "schedule").first()
        if not sched_interval:
            db.add(Setting(key="interval_hours", value="6", category="schedule"))
        # Issue #1: por padrão o painel conta só software (drivers ficam como detalhe)
        ignore_drivers = db.query(Setting).filter(Setting.key == "ignore_drivers").first()
        if not ignore_drivers:
            db.add(Setting(key="ignore_drivers", value="true", category="patches"))
        db.commit()
    finally:
        db.close()


def _apply_dns_from_db():
    """Lê DNS das settings do banco e aplica no /etc/resolv.conf.
    Preserva o DNS interno do Docker (127.0.0.11) para resolução de containers."""
    db = SessionLocal()
    try:
        from app.core.database import Setting
        dns_servers = db.query(Setting).filter(Setting.key == "servers", Setting.category == "dns").first()
        search_domain = db.query(Setting).filter(Setting.key == "search_domain", Setting.category == "dns").first()

        if not dns_servers or not dns_servers.value or not dns_servers.value.strip():
            print("[dns] Nenhum DNS configurado no banco. Usando DNS padrão do container.")
            return

        dns_ips = [ip.strip() for ip in dns_servers.value.split(",") if ip.strip()]
        if not dns_ips:
            return

        search = search_domain.value.strip() if search_domain and search_domain.value else ""

        # Monta resolv.conf: preserva Docker DNS + adiciona DNS customizado
        lines = []
        if search:
            lines.append(f"search {search}")

        # Mantém DNS interno do Docker (resolver de containers)
        lines.append("nameserver 127.0.0.11")

        # Adiciona DNS customizado da rede
        for ip in dns_ips:
            lines.append(f"nameserver {ip}")

        # Adiciona options do Docker
        lines.append("options edns0 trust-ad ndots:0")

        resolv_path = "/etc/resolv.conf"

        try:
            # Remove symlink se existir
            if os.path.islink(resolv_path):
                os.unlink(resolv_path)

            with open(resolv_path, "w") as f:
                f.write("\n".join(lines) + "\n")

            print(f"[dns] DNS aplicado do banco (preservando Docker DNS): {', '.join(dns_ips)}" + (f" | search: {search}" if search else ""))
        except PermissionError:
            print("[dns] Sem permissão para escrever /etc/resolv.conf")
        except Exception as e:
            print(f"[dns] Erro ao aplicar DNS: {e}")
    finally:
        db.close()


app = FastAPI(
    title="Tabularium",
    description="Inventário de máquinas Windows em domínio",
    version="0.2.0",
    lifespan=lifespan,
    redirect_slashes=False,
)

# Rotas da API
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(hosts.router)
app.include_router(reports.router)
app.include_router(settings_api.router)
app.include_router(discovery.router)
app.include_router(activity.router)
app.include_router(vulnerabilities.router)
app.include_router(tasks.router)


# Health check
@app.get("/api/health")
def health():
    return {"status": "ok"}


# Frontend estático (em produção serve pelo Nginx, mas facilita dev)
frontend_path = os.path.join(os.path.dirname(__file__), "..", "..", "frontend")
if os.path.isdir(frontend_path):
    app.mount("/", StaticFiles(directory=frontend_path, html=True), name="frontend")
