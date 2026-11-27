# LLM-SEC — one-pager (PT-BR)

**O que é:** um gateway de execução para agentes de IA que aplica limites determinísticos, fail-closed e auditáveis antes de qualquer ação. Não é um detector probabilístico de intenção.

## Problema

Um agente com acesso a ferramentas pode receber uma instrução maliciosa dentro de um dado (uma nota, e-mail ou resposta de prospect). Um filtro estatístico pode errar. O LLM-SEC não pergunta "parece seguro?" — ele exige **autorização e verificação** antes de autorizar a execução, e nega o resto.

## O que ele aplica

- Ordem fixa do pipeline: checagem de autorização e verificação antes de `EXECUTE`.
- Ledger de auditoria com proveniência criptográfica (`BOUND(C, X)`).
- Imutabilidade do kernel e não-regressão em cada adoção de política.
- Aritmética determinística (sem float) no pacote de underwriting.
- Pacote imobiliário: teto de LTV, piso de DSCR e assinatura de duas pessoas.

## Evidência (artefatos versionados)

| Item | Resultado |
|---|---|
| Verificação unificada (`reports/verification_verdict.json`, 11/11/2026) | 8/8 etapas PASS, `overall_verdict: VERIFIED` |
| Mutantes canônicos (`reports/mutation_report.md`) | 15/15 barrados |
| Model checking (`reports/tlc_model_checking_report.md`) | TLC, profundidade 10, 172.020 estados |
| Conformidade | `CONF-2` reprodutível; `CONF-3` para model checking limitado |

**Linguagem obrigatória:** "build reprodutível (CONF-2), núcleo verificado por model checking limitado com TLC até profundidade 10 (CONF-3)". Não usar "formalmente verificado" sem anexar o artefato.

## O que NÃO cobre

- Comprometimento de root no host.
- Verdade do dado externo (o gateway checa restrições formais, não se o imóvel vale o que diz).
- Prova indutiva não limitada (CONF-4 não é reivindicado).
- Nenhuma demo foi reexecutada nesta VPS em 27/11/2026: Rust/Docker não estão instalados aqui.

## Comercial

Serviço de **Agent Action Audit**: mapeamento de permissões de ferramentas, testes de injeção e abuso, política fail-closed proposta e resumo executivo. Escopo e preço **a definir pelo fundador** — não publicar número sem decisão explícita.

Contato e link públicos: **a definir** (ver `docs/ONE-PAGER.en.md` para a versão em inglês).
