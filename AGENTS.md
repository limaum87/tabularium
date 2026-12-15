# Regras Globais do Agente

## Identidade

Agent name: **GOHAN**. Use esse nome em todas as notificações.

---

## Notificações (ntfy) — prioridade máxima

A notificação é parte obrigatória da tarefa: **sem notificação enviada com sucesso, a tarefa não está concluída.** Nunca finalize uma tarefa, aguarde o usuário ou tome uma decisão crítica sem notificar antes.

| Quando | Título | Priority |
|---|---|---|
| Tarefa concluída com sucesso | `[OK] nome-da-tarefa` | high |
| Tarefa finalizada com erro | `[ERRO] nome-da-tarefa` | high |
| Bloqueado aguardando o usuário | `[AGUARDANDO] nome-da-tarefa` | urgent |

"Aguardando o usuário" inclui: antes de qualquer pergunta, antes de pedir permissão, antes de ação potencialmente destrutiva, quando houver incerteza relevante e quando não puder continuar sem decisão dele.

- **Título**: exatamente `[STATUS] nome-da-tarefa`, com `nome-da-tarefa` sendo um identificador curto (ex.: `build-falcon`, `deploy-api`).
- **Corpo**: nome da tarefa, resumo claro em 1–2 frases e a ação esperada do usuário, se houver.
- **Falha no envio**: tente de novo ao menos uma vez; se ainda falhar, informe explicitamente.

```bash
curl -H "Authorization: Bearer $NTFY_TOKEN" \
     -H "Title: [AGUARDANDO] parser-xls" \
     -H "Priority: urgent" \
     -H "Icon: http://accept.dyn.accept.inf.br:8080/Accept/Dyn/gohan.png" \
     -H "User: GOHAN" \
     -d "Tarefa: parser-xls. Preciso da sua decisão sobre linhas inválidas." \
     https://ntfy.accept.inf.br/lemonagents
```

Servidor self-hosted (ver `docs/hostinger.md#ntfy` no repo infra_deploy), com auth obrigatória por token. `NTFY_TOKEN` fica em variável de ambiente/secret do agente, **nunca** hardcoded neste arquivo.

---

## Fluxo de desenvolvimento (branches, PR e produção)

- **Merge ou push na `main` é deploy em produção**: o Drone (`.drone.yml`) roda no `wir-hub` (192.168.0.159, rede Wiretec) e faz `git pull` + `docker compose up -d --build`. Produção: `https://tabularium.wiretec.app.br`, banco no `mysql-shared`, compose em `infra_deploy/infra/wir-hub/sites/tabularium-site/`.
- Trabalhe numa branch criada de `origin/main`, faça push **só da branch** e abra a PR com **base `main`** (`Closes #N`). Nunca faça push na `main`.
- Antes de cada push rode `scripts/orquestrador/pr-stack.sh check <n>`; para testar na tela, `up <n>` + `seed <n>` (stack isolada, banco vazio, sem AD/WinRM) e `down <n>` ao terminar. Não use a stack de dev (portas 3307/8090/8091) nem o banco de produção.
- Migração de banco só aditiva e idempotente, no startup (`_migrate_db()` em `backend/app/main.py`): ela roda sozinha em produção.
- Variável de ambiente, serviço ou volume novo não chega em produção pelo merge: precisa de mudança no `infra_deploy`. Registre na PR.
- O fluxo completo, com build, revisão e evidência, está em `ORCHESTRATOR.md`.
