---
artifact_contract: ce-unified-plan/v1
artifact_readiness: implementation-ready
product_contract_source: ce-brainstorm
execution: code
---

# Verificação de vulnerabilidades WordPress no Site survey

## Goal Capsule

- **Objetivo:** permitir que o proprietário identifique componentes WordPress potencialmente vulneráveis e priorize suas atualizações.
- **Meio:** integrar o WPScan ao Site survey (KTD1).
- **Autoridade de produto:** decisões do brainstorm com o proprietário do projeto.
- **Condições de parada:** não habilitar a integração em produção sem comprovar a contenção de rede e a adequação da licença aplicável.
- **Perfil de execução:** implementação em unidades sequenciais, com testes locais e dados sintéticos.
- **Entrega:** preservar as convenções do repositório e as instruções posteriores do usuário.

## Product Contract

### Summary

O Site survey verificará automaticamente vulnerabilidades conhecidas no WordPress e nos plugins e temas identificados. O relatório apresentará um inventário com informações que ajudem o proprietário a priorizar atualizações.

### Problem Frame

Um proprietário pode não saber que versões instaladas têm vulnerabilidades conhecidas. Saber quais componentes precisam de atualização ajuda a reduzir a exposição antes de uma possível exploração.

### Key Decisions

- **Verificação integrada ao survey** (session-settled: user-directed — chosen over an optional survey check or separate flow: o proprietário deve recebê-la automaticamente). Governs R1.
- **Modo discreto por padrão, com alternativa abrangente** (session-settled: user-directed — chosen over a single fixed mode: o usuário escolhe entre menor volume de requisições e maior cobertura). Governs R2.
- **Resultado de vulnerabilidades independente do comprometimento** (session-settled: user-approved — chosen over incorporating vulnerabilities into the compromise verdict: uma versão vulnerável não demonstra invasão). Governs R9.
- **Análise externa sem acesso administrativo** (session-settled: user-directed — chosen over administrative access: manter a experiência atual nesta primeira versão, aceitando cobertura incompleta). Governs R3, R7.

### Requirements

**Execução e cobertura**

- R1. Executar a verificação de vulnerabilidades automaticamente em cada Site survey.
- R2. Oferecer busca discreta por padrão e permitir ao usuário escolher uma busca mais abrangente antes de iniciar o survey.
- R3. Realizar a verificação sem credenciais administrativas.
- R4. Identificar, conforme possível, o WordPress e seus plugins e temas instalados a partir do acesso externo.

**Inventário e recomendações**

- R5. Listar todos os componentes identificados e destacar aqueles associados a vulnerabilidades conhecidas.
- R6. Para cada componente, apresentar a versão identificada e, para cada vulnerabilidade conhecida associada, sua descrição, gravidade e versão que corrige o problema quando disponíveis.
- R7. Indicar quando a versão de um componente identificado não puder ser determinada e recomendar ao proprietário confirmar se está atualizada.
- R8. Explicar que o inventário externo pode não incluir todos os componentes instalados.
- R9. Apresentar vulnerabilidades separadamente do veredito de comprometimento e não alterar esse veredito devido a elas.

**Resultado e limitações**

- R10. Indicar quando a verificação ou a consulta à base de vulnerabilidades não for concluída.
- R11. Não apresentar uma verificação incompleta como ausência de vulnerabilidades.
- R12. Identificar informações de gravidade ou de versão corrigida indisponíveis como tal, sem inventar valores.

### Acceptance Examples

- **Covers R5, R6, R9:** um plugin identificado com versão vulnerável aparece no inventário com a vulnerabilidade, a gravidade e a versão corrigida disponíveis; isso não altera o veredito de comprometimento.
- **Covers R5, R7, R8:** um tema identificado sem versão aparece no inventário com a versão não identificada e a recomendação de verificar sua atualização; o relatório esclarece a cobertura limitada.
- **Covers R10, R11:** se a consulta à base falhar, o relatório informa que a verificação não foi concluída e não afirma ausência de vulnerabilidades.
- **Covers R1, R2:** um survey usa a busca discreta quando o usuário não escolhe outro modo; a busca abrangente pode ser selecionada antes da execução.

### Scope Boundaries

- A primeira versão não solicita acesso administrativo nem altera componentes do site.
- A correspondência com uma vulnerabilidade conhecida não comprova exploração nem comprometimento.

### Dependencies and Assumptions

- O proprietário do projeto informou que possui licença do WPScan. Confirmar a aplicabilidade ao uso pretendido, incluindo exibição e eventual retenção dos dados, com base nos termos concretos dessa licença.
- A cobertura, as informações de gravidade e as versões corrigidas dependem dos dados disponíveis e da possibilidade de identificar componentes externamente.
- O planejamento deve preservar as proteções existentes de saída de rede do scanner ao considerar a integração.

### Sources

- `README.md` — comportamento e limites atuais do Site survey e proteção de saída de rede.
- [WPScan: preços e uso da API](https://wpscan.com/pricing/) — condições gerais publicadas e limites de consultas.
- [WPScan: licença do scanner](https://github.com/wpscanteam/wpscan/blob/master/LICENSE) — termos publicados do software; conferir a licença aplicável ao projeto.
- [WPScan: API de vulnerabilidades](https://wpscan.com/api/) — condições e documentação da base.


---

## Planning Contract

### Key Technical Decisions

- KTD1. **Executar o CLI WPScan como subprocesso controlado pelo site-worker**, com versão fixada e saída JSON normalizada. Não reconstruir a enumeração WordPress no Mandacaru; usar os modos de detecção suportados pela versão fixada e restringir a enumeração a core, plugins e temas. Governs R1–R6.
- KTD2. **Aplicar isolamento obrigatório de saída ao subprocesso:** conectar o WPScan ao proxy SOCKS existente com resolução remota de nomes (`socks5h`) e impedir conexões diretas por uma barreira de rede efetiva, inclusive em redirects, atualizações e consultas API. A opção de proxy sozinha não garante confinamento. Se essa barreira não puder ser comprovada no ambiente de implantação, a verificação deve ficar indisponível e o survey deve continuar com estado incompleto. Governs R3, R10–R11.
- KTD3. **Separar inventário, identificação e cobertura da consulta:** registrar por componente versão, origem/confiança disponível e estado de consulta; somente classificar como afetado quando a versão e os dados retornados sustentarem a correspondência. Ausência de versão, metadados ou resposta da API nunca equivale a ausência de vulnerabilidades. Governs R5–R8, R10–R12.
- KTD4. **Tratar dados da API como conteúdo sob licença:** não gravar payloads brutos, logs, cache ou detalhes de vulnerabilidades até verificar direitos específicos de exibição e retenção; preservar apenas o inventário e estados permitidos. Planejar apresentação sob demanda e tratamento de indisponibilidade, sujeito aos termos reais da licença. A página pública da API restringe cache e armazenamento permanente; o contrato particular pode diferir. Governs R5–R6, R10–R12.
- KTD5. **Falhas isoladas e orçamento limitado:** rodar a verificação em paralelo com o survey após estabelecer a identidade do site, com prazo próprio dentro dos limites do worker e cancelamento do processo e descendentes. Resultados parciais devem sobreviver no relatório quando permitido. Governs R1, R10–R11.
- KTD6. **Compatibilidade explícita:** novas opções têm padrão discreto em requisições antigas; jobs já enfileirados e relatórios antigos continuam legíveis. A escolha deve sobreviver ao fluxo de executar novamente uma análise. Governs R1–R2.

### Desenho de alto nível

O formulário envia a opção de profundidade para `/site-scan`, que a encaminha ao job. Após a identificação do host e esquema válidos no survey, o site-worker inicia o WPScan isolado. Um adaptador converte sua saída em inventário e estados de cobertura; a camada de relatório combina esse resultado com os dados de vulnerabilidades autorizados, sem alimentar o scorer. O dashboard apresenta a seção separadamente. A ausência ou falha de qualquer dependência resulta em estado incompleto, sem interromper o relatório de comprometimento.

### Premissas e riscos

- A versão e os argumentos concretos do WPScan, seu formato JSON, a disponibilidade de CVSS e os códigos de saída devem ser verificados contra a versão fixada com fixtures sintéticas; não presumir que campos ou modo passivo provem cobertura completa.
- O proxy atual valida DNS e destinos públicos, mas não limita por si só o tráfego direto de outro processo. Verificar também limites de host, redirecionamentos, acesso à API e bloqueio de resolução local. Nenhuma barreira de contenção foi demonstrada nesta pesquisa.
- A documentação pública da API proíbe cache e armazenamento permanente; os termos da licença já detida pelo usuário precisam ser verificados antes de escolher qualquer persistência ou habilitar a funcionalidade em produção. Quando a exibição sob demanda não for autorizada ou a API falhar, mostrar estado incompleto.
- O plano não pressupõe que a opção mais abrangente consiga enumerar tudo; definir limites conservadores de requisições, concorrência e tempo no momento da integração.

---

## Implementation Units

### U1. Contrato de solicitação e compatibilidade

**Objetivo:** transportar a opção de profundidade até o worker sem quebrar clientes nem jobs antigos.<br>
**Requisitos:** R1, R2.<br>
**Dependências:** nenhuma.<br>
**Arquivos:** `src/api/main.py`, `src/workers/celery_app.py`, `frontend/src/lib/api.ts`, `frontend/src/components/Dashboard.tsx`, `tests/test_api.py`, `tests/test_site_engine.py`.

**Abordagem:** adicionar valor validado de modo discreto/abrangente, com padrão para chamadas antigas; propagar a escolha ao task e às ações de executar novamente. Respeitar a compatibilidade de deploy entre versões de API e worker, já considerada para checkout.

**Cenários de teste:**
- Pedido antigo sem opção e job antigo usam o padrão discreto.
- Pedido com modo abrangente chega ao worker; valor inválido é rejeitado.
- Executar novamente preserva o modo selecionado.

**Verificação:** contratos antigos e novos passam nas suítes de API e worker.

### U2. Empacotamento e execução isolada do WPScan

**Objetivo:** executar o scanner com limites de recursos e saída estruturada, sem acesso direto à rede.<br>
**Requisitos:** R1–R4, R10–R11.<br>
**Dependências:** U1.<br>
**Arquivos:** `Dockerfile`, `docker-compose.yml`, `deploy/docker-compose.prod.yml`, `seccomp_profile.json`, `src/scanner/egress_proxy.py`, `src/scanner/wpscan_runner.py` (novo), `tests/test_wpscan_runner.py` (novo), `tests/test_netguard.py`, `tests/test_deploy_config.py`, `README.md`.

**Abordagem:** fixar release e dependências do CLI; usar configuração e token protegidos, sem argumento visível em processos ou logs; ativar somente enumeração necessária e desabilitar exploração, brute force e coleta de usuários. Confinar todas as conexões em rede isolada, com proxy `socks5h` e controle de egress que impeça bypass, mantendo o processo sem privilégios; preservar verificação TLS. Limitar tempo, concorrência, saída e tamanho dos dados. Assegurar cancelamento e limpeza em timeout ou falha. Não usar `--force` para ultrapassar bloqueios do site. Atualizações de metadados ocorrem fora da execução de scan, de maneira controlada e licenciada.

**Cenários de teste:**
- O processo recebe modo e destinos esperados sem expor o token ou aceitar argumentos fornecidos pelo alvo.
- Destinos loopback, privados, link-local e DNS rebinding são bloqueados em conexões e redirects.
- Uma tentativa de conexão direta ou DNS local fora do proxy falha no ambiente real de isolamento.
- Timeout, falha de processo, saída excessiva e cancelamento encerram descendentes e retornam estado incompleto.
- Token ausente, API indisponível e respostas 403/429 não interrompem o survey nem viram resultado limpo.

**Verificação:** testes de contenção comprovam bloqueio efetivo no perfil de produção e no ambiente local; caso contrário manter desabilitado.

### U3. Normalização de inventário e vulnerabilidades

**Objetivo:** converter saída do scanner em dados claros e limitados.<br>
**Requisitos:** R4–R8, R10–R12.<br>
**Dependências:** U2.<br>
**Arquivos:** `src/scanner/wpscan_report.py` (novo), `tests/test_wpscan_report.py` (novo), `tests/fixtures/wpscan/` (novo).

**Abordagem:** mapear tipos e versões de core/plugins/temas, vulnerabilidades, correções, gravidade disponível e evidência; preservar desconhecidos como desconhecidos. A saída deve distinguir não WordPress, incompleto, parcial e concluído, assim como consulta não realizada ou falha por componente. Validar esquema da versão fixada e limitar campos, texto e quantidade; registrar truncamento. Criar fixtures sintéticas representativas, incluindo versões ausentes e respostas parciais.

**Cenários de teste:**
- Core, plugin e tema detectados aparecem inclusive quando não possuem vulnerabilidades retornadas.
- Um componente sem versão não é classificado como seguro nem como afetado sem evidência de versão.
- Vulnerabilidade confirmada tem severidade e correção disponíveis; campos ausentes são apresentados como indisponíveis.
- Dados inválidos, saída truncada, limites de API e dados parcialmente consultados resultam em estado parcial/incompleto.
- Alvo sem indícios de WordPress é distinguido de alvo que não pôde ser verificado.

**Verificação:** fixtures testam conversão e tratamento de limites sem contato com sites reais.

### U4. Orquestração, persistência permitida e relatórios

**Objetivo:** incorporar os estados do WPScan ao Site survey sem alterar o veredito.<br>
**Requisitos:** R1, R5–R12.<br>
**Dependências:** U2, U3.<br>
**Arquivos:** `src/scanner/site_engine.py`, `src/scanner/site_report.py`, `src/workers/celery_app.py`, `src/api/common.py`, `src/api/main.py`, `src/database/models.py`, `tests/test_site_engine.py`, `tests/test_site_report.py`, `tests/test_api.py`.

**Abordagem:** integrar execução limitada após resolução da identidade do host; observar redirecionamento fora do site e não investigar outro domínio como se fosse do proprietário. O relatório guarda apenas campos permitidos pelos termos aplicáveis; desenhar consulta sob demanda de detalhes sem cache quando necessário. Se a licença não autorizar a apresentação pretendida, manter a seção com estado de indisponibilidade. Não alterar a pontuação, o veredito ou os filtros existentes. Expor erros sanitizados e compatibilidade com relatórios históricos sem nova seção.

**Cenários de teste:**
- Resultado com vulnerabilidade aparece separado e não muda score/veredito de comprometimento.
- Timeout, falha de consulta e resposta parcial preservam o survey e sinalizam estado correto.
- Falha de homepage, bloqueio por WAF e redirecionamento para outro domínio não geram falsa cobertura.
- Resultados antigos sem a seção continuam serializáveis; dados da API não autorizados não aparecem em banco, artefatos ou logs.
- Reabertura de relatório reflete indisponibilidade de consulta sob demanda sem alegar ausência de vulnerabilidades.

**Verificação:** testes de integração demonstram isolamento de falhas e comportamento de persistência conforme licença.

### U5. Experiência no dashboard e documentação

**Objetivo:** tornar a profundidade e os resultados compreensíveis para o proprietário.<br>
**Requisitos:** R2, R5–R12.<br>
**Dependências:** U1, U3, U4.<br>
**Arquivos:** `frontend/src/components/ScanForm.tsx`, `frontend/src/components/Dashboard.tsx`, `frontend/src/components/SiteReport.tsx`, `frontend/src/components/WordPressSection.tsx` (novo), `frontend/src/lib/api.ts`, `README.md`, testes de interface a definir conforme infraestrutura existente.

**Abordagem:** seguir os padrões de formulário e seções de checkout; explicar diferença de profundidade, inventário incompleto, versão desconhecida e estados de falha. Renderizar texto externo como texto, sem HTML confiável; fornecer severidade e versão corrigida quando disponíveis. Manter relatórios antigos funcionais.

**Cenários de teste:**
- O padrão discreto e a opção abrangente chegam à API corretamente.
- Inventário mostra componentes sem achados e destaca os vulneráveis.
- Versão desconhecida, correção desconhecida, indisponibilidade e cobertura parcial são distintas.
- Dados ausentes em relatórios históricos não quebram a tela.
- Conteúdo malicioso vindo de fornecedor ou site é tratado como texto.

**Verificação:** build TypeScript e inspeção da interface com fixtures de estados diversos.

---

## Verification Contract

- Executar `pytest` nas suítes mencionadas nas unidades e nas suítes relacionadas a site survey, rede e API; ampliar para a suíte do projeto quando houver ambiente adequado.
- Executar `npm run build` em `frontend/` e validar os estados da interface.
- Exercitar contenção de rede no mesmo tipo de ambiente de produção, incluindo bypass direto, DNS rebinding, redirects e encerramento de subprocessos.
- Usar testbed local e dados sintéticos; nenhuma varredura externa é necessária para validar o contrato.
- Verificar termos específicos da licença antes de habilitar dados WPScan e testar ausência de persistência indevida.

---

## Definition of Done

- U1–U5 satisfazem os cenários listados e os requisitos R1–R12.
- A verificação incompleta é visível e nunca é interpretada como ausência de vulnerabilidades; o veredito existente permanece independente.
- A barreira de rede é comprovada no ambiente de implantação e os direitos de uso e retenção foram confirmados antes de habilitar a integração.
- Testes e build aplicáveis passam; limitações ambientais são registradas. Código e artefatos de experimentos abandonados são removidos.

### Referências técnicas adicionais

- [WPScan: documentação de uso](https://github.com/wpscanteam/wpscan/wiki/WPScan-User-Documentation) — dados de vulnerabilidade dependem de API e o scanner pode continuar sem eles.
- [WPScan: termos da API](https://wpscan.com/api/) — restrições públicas de cache e armazenamento, sujeitas ao contrato aplicável.
- [Kali: opções do WPScan](https://www.kali.org/tools/wpscan/) — `socks5h` transfere a resolução de nomes para o proxy.
