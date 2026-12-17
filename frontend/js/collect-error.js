// Issue #7 — motivo da última falha de coleta por host.
// hosts.last_collect_error guarda um JSON simples com categoria e detalhes
// (montado em backend/app/core/collect_errors.py). Texto que não parseia como
// JSON cai no fallback (registros antigos ou valor gravado à mão).
// ATENÇÃO: hostname, nome resolvido e mensagem vêm da máquina inventariada e
// NÃO são confiáveis — as telas escapam com esc() antes de qualquer innerHTML.

function parseCollectError(raw) {
  if (!raw) return null;
  try {
    const v = JSON.parse(raw);
    if (v && typeof v === 'object') return v;
  } catch (e) { /* texto puro — fallback abaixo */ }
  return { category: 'unexpected', message: String(raw) };
}

function collectErrorMessage(err) {
  if (!err) return '';
  switch (err.category) {
    case 'identity_mismatch':
      if (err.resolved_ip && err.remote_name) {
        return `DNS desatualizado: o nome ${err.requested || 'cadastrado'} aponta para o IP ${err.resolved_ip}, que responde como ${err.remote_name}.`;
      }
      return `DNS desatualizado: o nome ${err.requested || 'cadastrado'} responde como ${err.remote_name || 'outra máquina'}.`;
    case 'identity_ip':
      return 'Host cadastrado só por IP — identidade não confirmável.';
    case 'identity_unreadable':
      return 'Não foi possível ler o nome da máquina remota (identidade não confirmável).';
    case 'conn_refused':
      return 'Conexão recusada pelo host (WinRM/SSH).';
    case 'conn_timeout':
      return 'Tempo esgotado na conexão (WinRM/SSH timeout).';
    case 'dns_unresolved':
      return 'Nome do host não resolve no DNS.';
    case 'auth_failed':
      return 'Falha de autenticação (credencial recusada pelo host).';
    case 'winrm_unavailable':
      return 'Host online, mas sem WinRM (5985) nem SSH (22) — possível firewall ou SO não identificado.';
    default:
      return err.message || 'Erro inesperado durante a coleta.';
  }
}
