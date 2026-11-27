# Serviço — Agent Action Audit (LLM-SEC)

Status: **rascunho comercial**. Preço e prazo final são decisão do fundador; não publicar números inventados.

## Objetivo

Mapear o que um agente de IA pode fazer, testar se esse poder pode ser excedido por injeção ou abuso de ferramentas, e entregar um conjunto de políticas fail-closed com evidência reproduzível.

## Duração

1–2 semanas, dependendo do número de ferramentas/MCP servers e da disponibilidade de um interlocutor técnico do cliente.

## Entradas (fornecidas pelo cliente)

- Lista de agentes, ferramentas e escopos de permissão (incluindo MCP servers).
- Fluxos críticos que não podem ser violados (ex.: "nunca enviar mensagem sem humano").
- Acesso a um ambiente de teste **isolado** — nunca produção.
- Critério de aceite escrito: o que conta como violação.

## Saídas

1. **Mapa de permissões** — o que cada agente pode chamar e com que autoridade.
2. **Threat model** — fronteiras de confiança e STRIDE resumido.
3. **Testes de injeção e abuso de ferramentas** — resultados mapeados para OWASP LLM Top 10.
4. **Política fail-closed proposta** — nega por padrão, com trilha de auditoria.
5. **Resumo executivo** — riscos ranqueados, esforço de remediação, o que não foi coberto.
6. **Evidência reproduzível** — comandos e artefatos versionados, sem promessa além do CONF obtido.

## Limites explícitos

- Não modificar kernel, TLA+ specs ou reivindicações de conformidade do LLM-SEC.
- Não executar nada contra sistemas de terceiros sem escopo escrito.
- Não prometer "segurança garantida"; usar sempre a linguagem CONF-1/2/3 com artefato.
- Fora de escopo: root do host, verdade de dado externo, prova ilimitada.

## Preço

**A definir pelo fundador.** Este rascunho não inventa valor, modalidade ou condição de pagamento.

## Aceite

O cliente assina o critério de violação antes do início. O relatório final é aceito quando cada achado tem comando reproduzível ou artefato correspondente, e cada recomendação indica se é reversível.
