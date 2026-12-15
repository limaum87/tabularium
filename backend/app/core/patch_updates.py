"""Regras de classificação e contagem de updates pendentes (issue #1).

IUpdate.Type do Windows Update Agent:
    1 = Software (cumulative updates, definições do Defender, MSRT, ...)
    2 = Driver (pacotes de driver obsoletos que o WU lista mas não baixa)

Registros gravados por collectors antigos (ou por versões anteriores do
backend) ficam com update_type NULL (desconhecido) e contam como software
para não esconder nada. Nenhum registro é apagado: o tipo é só um atributo
a mais no dado cru.
"""
from app.core.database import Setting

UPDATE_TYPE_SOFTWARE = 1
UPDATE_TYPE_DRIVER = 2

SETTING_KEY_IGNORE_DRIVERS = "ignore_drivers"
SETTING_CATEGORY_PATCHES = "patches"

# Representações aceitas para configurações booleanas (case-insensitive).
# Mesma regra espelhada em frontend/settings.html (parseBoolSetting).
_BOOL_TRUE = ("true", "1", "yes", "on", "sim")
_BOOL_FALSE = ("false", "0", "no", "off", "nao", "não")


def parse_bool_setting(value, default=None):
    """Interpreta um booleano de settings (bool ou string).

    Reconhece true/1/yes/on/sim e false/0/no/off/nao/não (case-insensitive,
    espaços ignorados). Qualquer outro valor (ou ausente) devolve `default`.
    """
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in _BOOL_TRUE:
        return True
    if text in _BOOL_FALSE:
        return False
    return default


def normalize_update_type(raw):
    """Normaliza o tipo recebido (int ou string numérica) para SMALLINT ou None."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        value = raw
    else:
        text = str(raw).strip()
        if not text:
            return None
        try:
            value = int(text)
        except ValueError:
            return None
    if 0 <= value <= 32767:
        return value
    return None


def is_driver_update(update_type):
    """True somente quando o Windows Update declarou o item como driver (Type=2)."""
    return normalize_update_type(update_type) == UPDATE_TYPE_DRIVER


def compute_pending_counts(items):
    """Conta pendentes separando software de drivers.

    items: iterável de tuplas (update_type, severity).
    - pending_count: software (tipo desconhecido conta como software)
    - driver_pending_count: drivers (IUpdate.Type = 2)
    - critical_pending: somente software com severidade Critical
    """
    software = 0
    drivers = 0
    critical = 0
    for update_type, severity in items:
        if is_driver_update(update_type):
            drivers += 1
            continue
        software += 1
        if (severity or "").strip().lower() == "critical":
            critical += 1
    return {
        "pending_count": software,
        "driver_pending_count": drivers,
        "critical_pending": critical,
    }


def build_pending_kpi(software, drivers, critical, ignore_drivers):
    """KPI efetivo conforme a configuração ignore_drivers.

    Com ignore_drivers=True (default) o painel conta só software; com False
    conta tudo, como antes da issue #1.
    """
    return {
        "ignore_drivers": bool(ignore_drivers),
        "pending_count": software if ignore_drivers else software + drivers,
        "pending_software": software,
        "pending_drivers": drivers,
        "critical_pending": critical,
    }


def ignore_drivers_enabled(db):
    """Lê a configuração patches/ignore_drivers. Ausente/inválido = True (default)."""
    try:
        row = (
            db.query(Setting)
            .filter(Setting.key == SETTING_KEY_IGNORE_DRIVERS)
            .first()
        )
    except Exception:
        return True
    if row is None:
        return True
    return parse_bool_setting(row.value, default=True)
