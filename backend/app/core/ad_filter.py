"""Issue #10 — filtro de contas de computador descobertas no AD.

A descoberta do AD (manual em backend/app/api/discovery.py e automática em
backend/app/main.py) lê `userAccountControl` e `lastLogonTimeStamp` de cada
conta de computador e decide se ela deve ser ignorada:

- conta desativada: bit ACCOUNTDISABLE (0x2) de `userAccountControl`;
- conta obsoleta: `lastLogonTimeStamp` (FILETIME, 100 ns desde 1601-01-01 UTC)
  mais antigo que `ad.stale_days` dias (default 90; 0 desliga o filtro por data).

Conta sem `lastLogonTimeStamp` (ausente, 0 ou "<never>") não é filtrada por
data: o AD só preenche o atributo depois do primeiro logon, e uma conta recém
criada (ou recém-promovida a DC) não pode ser descartada por falta de dado.
Atenção ao sentinela: com o schema do AD carregado, o ldap3 converte FILETIME
`0` em `datetime(1601, 1, 1, tzinfo=UTC)` — essa data também é tratada como
"sem logon conhecido", do mesmo jeito que o 0 inteiro/string.
Conta cujo `userAccountControl` não pôde ser lido também não é descartada.

`lastLogonTimeStamp` replica com atraso de até ~14 dias, por isso o limite
default é bem maior (90 dias). E a decisão final é sempre conservadora:
ignorar só quando o dado comprova desativação ou inatividade.
"""

import re
from datetime import datetime, timedelta, timezone

# Bit 0x2 (ACCOUNTDISABLE) de userAccountControl.
UAC_ACCOUNTDISABLE = 0x2

# Segundos entre 1601-01-01 (época do FILETIME) e 1970-01-01 (época Unix).
FILETIME_EPOCH_DELTA_SECONDS = 11644473600
FILETIME_TICKS_PER_SECOND = 10_000_000  # 100 ns

SETTING_KEY_STALE_DAYS = "stale_days"
SETTING_CATEGORY_AD = "ad"
DEFAULT_STALE_DAYS = 90
# Teto sanitário para ad.stale_days (~100 anos). Acima disso o valor é rejeitado
# na escrita (422) e limitado na leitura, para nunca estourar aritmética de data.
MAX_STALE_DAYS = 36500

# Sentinela do FILETIME zero (1601-01-01 UTC), inclusive como datetime devolvido
# pelo ldap3 quando o schema do AD está carregado.
FILETIME_ZERO_DATETIME = datetime(1601, 1, 1)

REASON_DISABLED = "disabled"
REASON_STALE = "stale"

_INT_RE = re.compile(r"^-?\d+$")


def parse_stale_days_strict(value):
    """Interpreta `ad.stale_days` para validação/salvamento.

    Aceita inteiro entre 0 e MAX_STALE_DAYS (int ou string numérica, sem
    espaços internos). Devolve o int normalizado ou None quando inválido
    (negativo, decimal, acima do teto, vazio ou não numérico). 0 desliga o
    filtro por data.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= MAX_STALE_DAYS else None
    text = str(value).strip()
    if not text or not _INT_RE.match(text):
        return None
    parsed = int(text)
    return parsed if 0 <= parsed <= MAX_STALE_DAYS else None


def parse_stale_days(value, default=DEFAULT_STALE_DAYS):
    """Interpreta `ad.stale_days` na leitura (descoberta).

    Ausente/inválido/negativo cai no default (90); 0 é preservado (filtro
    por data desligado). Valor já salvo acima de MAX_STALE_DAYS é limitado ao
    teto (mantendo a intenção de "quase nunca obsoleto" sem risco de overflow).
    """
    if value is None or isinstance(value, bool):
        return default
    if isinstance(value, int):
        parsed = value
    else:
        text = str(value).strip()
        if not text or not _INT_RE.match(text):
            return default
        parsed = int(text)
    if parsed < 0:
        return default
    return min(parsed, MAX_STALE_DAYS)


def parse_uac(value):
    """Interpreta `userAccountControl` (int, string numérica ou ausente)."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, (list, tuple)):
        # ldap3 pode devolver valores múltiplos; usa o primeiro
        return parse_uac(value[0]) if value else None
    text = str(value).strip()
    if not text or not _INT_RE.match(text):
        return None
    try:
        return int(text)
    except ValueError:
        return None


def is_account_disabled(user_account_control):
    """True somente quando `userAccountControl` comprova ACCOUNTDISABLE (0x2)."""
    uac = parse_uac(user_account_control)
    if uac is None:
        return False
    return bool(uac & UAC_ACCOUNTDISABLE)


def filetime_to_datetime(value):
    """Converte `lastLogonTimeStamp` para datetime UTC naive (ou None).

    Aceita FILETIME como int ou string numérica, ou datetime (o ldap3 converte
    quando o atributo está no schema do servidor). Valores ausentes, 0,
    "<never>" ou não interpretáveis devolvem None (logon desconhecido).
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, datetime):
        if value.tzinfo is not None:
            value = value.astimezone(timezone.utc).replace(tzinfo=None)
        # ldap3 com schema AD converte FILETIME 0 em datetime(1601,1,1,UTC):
        # é o sentinela de "sem logon", não uma data real.
        if value <= FILETIME_ZERO_DATETIME:
            return None
        return value
    if isinstance(value, (list, tuple)):
        return filetime_to_datetime(value[0]) if value else None
    if isinstance(value, int):
        filetime = value
    elif isinstance(value, str):
        text = value.strip()
        if not text or not _INT_RE.match(text):
            return None
        filetime = int(text)
    else:
        return None
    if filetime <= 0:
        return None
    seconds, remainder = divmod(filetime, FILETIME_TICKS_PER_SECOND)
    try:
        return (
            datetime(1970, 1, 1)
            + timedelta(seconds=seconds - FILETIME_EPOCH_DELTA_SECONDS,
                        microseconds=remainder // 10)
        )
    except (OverflowError, ValueError):
        return None


def classify_account(user_account_control, last_logon_timestamp,
                     stale_days=DEFAULT_STALE_DAYS, now=None):
    """Decide se uma conta de computador do AD deve ser ignorada.

    Retorna {"ignore", "reason", "days_since_logon"}:
      - ignore=True, reason="disabled" (desativada — vale mesmo com limite 0);
      - ignore=True, reason="stale" (último logon além de stale_days);
      - ignore=False, reason=None (conta válida / sem dado para filtrar).
    `days_since_logon` é None quando o último logon é desconhecido.
    """
    now = now or datetime.utcnow()
    last_logon = filetime_to_datetime(last_logon_timestamp)

    elapsed_seconds = None
    days_since_logon = None
    if last_logon is not None:
        elapsed = now - last_logon
        # Compara em segundos (sem construir timedelta(days=limite)): um limite
        # grande nunca estoura e o resultado é o mesmo.
        elapsed_seconds = elapsed.total_seconds()
        days_since_logon = int(elapsed_seconds // 86400)
        if days_since_logon < 0:
            days_since_logon = 0  # relógio do DC à frente do backend

    if is_account_disabled(user_account_control):
        return {
            "ignore": True,
            "reason": REASON_DISABLED,
            "days_since_logon": days_since_logon,
        }

    limit = parse_stale_days(stale_days)
    if limit > 0 and elapsed_seconds is not None:
        if elapsed_seconds > limit * 86400:
            return {
                "ignore": True,
                "reason": REASON_STALE,
                "days_since_logon": days_since_logon,
            }

    return {
        "ignore": False,
        "reason": None,
        "days_since_logon": days_since_logon,
    }
