# Demo de 90 segundos — LLM-SEC

Roteiro para demonstrar o gateway **sem prometer mais do que a evidência permite**.
Idioma: PT-BR. Nada é enviado, publicado ou pago durante a demo.

> **Estado nesta VPS (27/11/2026):** não há toolchain Rust nem daemon Docker
> instalados, então a demo **não foi reexecutada aqui**. Os números abaixo vêm
> dos artefatos versionados em `reports/`, gerados em 11/11/2026
> (`verification_verdict.json`, commit `90a9877`). Execute o roteiro em uma
> máquina com Rust/Docker antes de usar com prospecto.

## Pré-requisito (uma vez)

```bash
# Opção A — máquina com Rust estável
cargo --version

# Opção B — cápsula reproduzível (recomendada)
docker build -t llmsec-gateway:0.1.0 .
```

## Roteiro (0:00 → 1:30)

| Tempo | O que mostrar | Comando / artefato | Frase sugerida |
|---|---|---|---|
| 0:00–0:15 | O problema | `README.md` §1 | "Agente de IA com ferramentas não deve poder agir fora da autoridade que recebeu. Detecção probabilística não é limite." |
| 0:15–0:35 | Pipeline fail-closed | `README.md` §2 | "A ordem do gate é determinística: autorização e verificação vêm antes de qualquer execução. Sem uma delas, a resposta é REJECT." |
| 0:35–0:55 | Mutantes | `cargo run -p mutation_engine` (ou `reports/mutation_report.md`) | "15 mutações canônicas, 15 barradas. Cada uma tem evidência versionada." |
| 0:55–1:10 | Model checking | `reports/tlc_model_checking_report.md` | "Model checking TLC com profundidade 10: 172.020 estados. É verificação limitada, não prova não limitada." |
| 1:10–1:25 | Domínio real | `bash packs/real-estate/run.sh` | "Pack imobiliário: teto de LTV, piso de DSCR e assinatura de duas pessoas. Demo + 6 ataques, todos barrados." |
| 1:25–1:30 | Fechamento honesto | `README.md` §7 | "Fora de escopo: compromise de root no host, verdade do dado externo e prova indutiva ilimitada." |

## Comando único (quando o ambiente tiver as ferramentas)

```bash
make verify
cat reports/verification_verdict.json
```

O último verificado registrou **8/8 etapas PASS**, veredito `VERIFIED`,
`CONF-2 (Reproducible)` e `CONF-3 (Bounded Model Checking, TLC, depth 10)`.

## Regras da demo

- Não usar palavra "formalmente verificado" sem anexar o artefato.
- Não dizer "seguro" — dizer qual obrigação PO foi checada e em que nível.
- Não prometer prazo, preço ou contrato na demo; encaminhar para o one-pager.
- Não rodar nada contra sistema de terceiros sem escopo escrito.
