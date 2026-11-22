# GouveaTech Code Audit

**Caracteres invisíveis. Riscos visíveis.**

[English](README.md) | [Português (Brasil)](README.pt-BR.md)

[![CI](https://github.com/gouveatech/gouveatech-code-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/gouveatech/gouveatech-code-audit/actions/workflows/ci.yml)
![Python 3.9 a 3.14](https://img.shields.io/badge/python-3.9%E2%80%933.14-blue)
![Sem dependências](https://img.shields.io/badge/depend%C3%AAncias-nenhuma-brightgreen)
[![Licença: MIT](https://img.shields.io/badge/licen%C3%A7a-MIT-green)](LICENSE)

Auditor de código-fonte offline para caracteres Unicode invisíveis, homóglifos, riscos de Trojan Source e artefatos de texto gerado por IA.

Código escrito ou editado por pessoas, por agentes de IA, ou copiado de assistentes de chat e de páginas web pode carregar caracteres que **nenhum revisor enxerga**:

- espaços de largura zero dentro de identificadores;
- controles bidirecionais que fazem o código aparecer de um jeito e executar de outro;
- letras cirílicas se passando por latinas;
- texto oculto em caracteres TAG, que agentes leem como instrução;
- links de rastreamento esquecidos pelo assistente.

O GouveaTech Code Audit encontra esses casos, explica cada um no seu contexto e corrige só o que dá para provar que é seguro corrigir.

![Saída do gtaudit scan na demonstração sintética](docs/images/scan.svg)

## O que é e o que não é

- **É** um auditor local e determinístico de **caracteres e artefatos textuais**. Cada achado aponta arquivo, linha, coluna e ponto de código Unicode.
- **Não é** um detector de texto gerado por IA. **Não** detecta marca d'água estatística (esquemas de amostragem de tokens) e **não** afirma que todo código gerado por IA carrega marcas.
- **Não** reescreve código para mudar a classificação de detectores de IA, **não** promete deixar código "indetectável" e nunca altera histórico Git, autoria ou informações legítimas de proveniência.
- **Nada sai da máquina.** Sem rede, sem telemetria e sem dependências: só a biblioteca padrão do Python.

## Problemas que resolve

| Risco | Exemplo | Por que importa |
|---|---|---|
| Invisíveis no código | `$tot`+U+200B+`al` | Dois identificadores iguais à vista são variáveis diferentes |
| Trojan Source (CVE-2021-42574) | U+202E, U+2066–2069 em strings e comentários | O código revisado não é o código executado |
| Homóglifos | <code>is&#x430;dmin</code> com `а` cirílico | Nomes falsificados, verificações burladas, busca quebrada |
| Instruções ocultas | Caracteres TAG (bloco U+E0000) | Texto invisível que agentes de IA leem como prompt |
| Caracteres de controle | BEL, NUL, controles C1 | Arquivos corrompidos, truques de terminal, mojibake |
| Artefatos de IA | `utm_source=chatgpt.com`, `oaicite`, `【4†source】` | Restos de texto copiado do assistente |

## Funcionalidades

- **Gravidade pelo contexto.** O mesmo invisível é *crítico* num identificador, *alto* dentro de string e *médio* em comentário. Um lexer leve distingue código, strings, comentários, marcação, prosa e exemplos de código em documentação nas linguagens PHP, JS/TS, Python, CSS/SCSS, JSON, HTML/XML/SVG/Vue, Markdown, SQL, PowerShell, shell/YAML/INI, Go e da família C.
- **Sem ruído com Unicode legítimo.** Nunca geram achado:
  - acentos, aspas tipográficas e travessões;
  - palavras inteiras em russo, grego ou chinês, e Σ/Δ/π usados como notação;
  - emojis compostos: família com ZWJ, VS16, keycaps, bandeiras e tons de pele;
  - ZWNJ/ZWJ ortográficos em persa e nas escritas índicas;
  - escapes ASCII explícitos como `"\u200B"`.
- **Decodifica o texto oculto em TAGs**, para você ver o que foi contrabandeado.
- **Somente leitura por padrão.** O `fix` mostra o diff antes e só altera invisíveis em comentários ou prosa. Nunca toca em strings, identificadores, regex ou marcação.
- **Prova que a correção é segura** antes de gravar:
  - **Bytes:** só os caracteres planejados saem, e a codificação e o BOM são preservados.
  - **Quebras de linha:** idênticas (CRLF continua CRLF).
  - **Estrutura:** as mesmas strings e comentários.
  - **Linguagem:** AST do Python idêntica, dados JSON idênticos e tokens PHP idênticos quando há `php`.
  - **Achados restantes:** todos os achados não corrigíveis continuam presentes.
- **Integrado ao Git:**
  - respeita o `.gitignore`;
  - `--changed` audita os arquivos alterados e os não rastreados;
  - `--staged` lê o índice;
  - o hook pre-commit opcional começa em modo aviso.
- **Auditoria de metadados Git (`git-meta`):** autores e committers inesperados, `Co-authored-by` e `Signed-off-by` não autorizados, assinatura obrigatória e caracteres ocultos nas mensagens dos commits.
- **Pronto para CI e agentes:** códigos de saída estáveis, relatório JSON só em ASCII e integrações prontas para Claude Code, OpenAI Codex e Gemini CLI.
- **Saída em inglês ou português do Brasil:** `--lang en|pt` ou `GTAUDIT_LANG`.

## Requisitos

- Python 3.9 ou superior, só a biblioteca padrão. A matriz de CI roda de 3.9 a 3.14 em Linux e Windows.
- Git (opcional), para `.gitignore`, `--changed` e `--staged`.
- PHP (opcional), para o `fix` provar que os tokens PHP não mudaram.

## Instalação

O projeto não está publicado no PyPI. Instale a partir do GitHub ou rode direto de um clone.

```bash
# Opção 1: instalação isolada com pipx (recomendada)
pipx install git+https://github.com/gouveatech/gouveatech-code-audit@v1.1.0

# Opção 2: dentro de um ambiente virtual
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
python -m pip install git+https://github.com/gouveatech/gouveatech-code-audit@v1.1.0

# Opção 3: sem instalar nada
git clone https://github.com/gouveatech/gouveatech-code-audit.git
python gouveatech-code-audit/gtaudit.py scan caminho/do/projeto
```

## Uso

| Objetivo | Comando |
|---|---|
| Auditar o diretório atual (respeita `.gitignore`) | `gtaudit scan` |
| Auditar arquivos ou pastas | `gtaudit scan src/ index.php` |
| Só os arquivos alterados (inclui não rastreados) | `gtaudit scan --changed` |
| Só o que vai no commit (lê o índice) | `gtaudit scan --staged` |
| Relatório JSON para CI e agentes | `gtaudit scan --format json --output gtaudit.json` |
| Mostrar também os informativos | `gtaudit scan --show-from info` |
| Saída em português | `gtaudit scan --lang pt` |
| Ver as correções seguras como diff (não grava nada) | `gtaudit fix` |
| Aplicar as correções exibidas | `gtaudit fix --apply` (pede confirmação; `--yes` em automação) |
| Auditar metadados dos commits (autores, coautorias, sign-offs, mensagens) | `gtaudit git-meta --range origin/main..HEAD` |

Sem instalar, use `python gtaudit.py` no lugar de `gtaudit`. As gravidades também são aceitas em português (`--fail-on alta`).

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | Nenhum achado na gravidade de falha ou acima dela (padrão: `high`) |
| 1 | Há achados na gravidade de falha ou acima dela |
| 2 | Erro de uso ou de configuração |
| 3 | Correção recusada por não ser comprovadamente segura |

### Auditoria somente leitura

O `scan` abre os arquivos apenas para leitura. A suíte de testes confere isso: o hash SHA-256 e a data de modificação continuam idênticos depois do `scan` e da simulação do `fix`.

Cada achado informa:

- arquivo, linha e coluna (em pontos de código, a partir de 1);
- o ponto de código e o nome Unicode;
- a classe e o contexto;
- a gravidade e a recomendação;
- um trecho em que os invisíveis aparecem como `⟦U+200B⟧`.

### Correção opcional e segura

![Simulação do gtaudit fix](docs/images/fix.svg)

A correção só é oferecida quando três condições valem ao mesmo tempo:

1. o caractere pertence a uma classe invisível removível (largura zero, formatação invisível, TAG, seletor de variação solto, não caractere, controle C0/C1, controle bidi);
2. ele está em **comentário** ou em **prosa**;
3. a linha não tem texto da direita para a esquerda, para que as marcas bidi legítimas fiquem.

A gravação é atômica (arquivo temporário e `os.replace`). Antes, o original vai para o backup, na pasta temporária do sistema ou em `--backup-dir`. Depois, o arquivo é relido e conferido.

### Gravidade por contexto

| Classe | Código | String | Comentário | Prosa (.md/.txt) |
|---|---|---|---|---|
| `bidi_control` | critical | critical | high | medium (info em linha RTL) |
| `unicode_tag` (texto oculto, decodificado) | critical | critical | critical | critical |
| `zero_width` | critical | high (BOM literal: medium) | medium | medium |
| `invisible_format` (soft hyphen...) | high | medium | low | low (soft hyphen: info) |
| `control_char` | high | medium (ESC: low) | medium | medium (form feed: info) |
| `mixed_script` (homóglifo) | high | medium | medium | medium |
| `space_homoglyph` (NBSP...) | high | low | info | info |
| `private_use` | high | low | medium | medium |
| `ai_artifact` | low | low | low | low |
| `bom` no início do arquivo | info. Mantido, porque o Windows PowerShell 5 precisa dele | | | |

## Configuração

Coloque um `.gtaudit.json` na raiz do projeto. Há um exemplo em [`examples/gtaudit.example.json`](examples/gtaudit.example.json).

```json
{
  "exclude": ["gerado/", "docs/legado/**"],
  "fail_on": "high",
  "show_from": "low",
  "allow": [
    {"path": "src/Texto/Separador.php", "codepoints": ["U+200B"], "reason": "separador intencional documentado"}
  ],
  "artifact_patterns": [{"pattern": "Gerado por \\w+ AI", "label": "Assinatura de gerador"}]
}
```

- **Excluídos por padrão:** `.git`, `vendor`, `node_modules`, `dist`, `build`, `__pycache__`, `.venv`, `.next`, `target`, `coverage`, arquivos minificados, source maps e arquivos de lock. Use `--no-default-excludes` para incluí-los.
- **Arquivos ignorados:** binários, arquivos que não são UTF-8 e arquivos acima do limite. Eles sempre aparecem listados com o motivo; nada é ignorado em silêncio.
- **Supressão na linha:** inclua `gtaudit-allow` ou `gtaudit-allow: U+200B` num comentário da mesma linha.

## Integração com o Git

- **Antes de commitar:** `gtaudit scan --changed`
- **No CI:** `gtaudit scan --format json --output gtaudit.json`. O código de saída decide se passa ou falha.
- **Hook pre-commit:** opcional e nunca instalado automaticamente. Crie `.git/hooks/pre-commit` com:

  ```sh
  #!/bin/sh
  exec sh "/caminho/para/gouveatech-code-audit/hooks/pre-commit"
  ```

  O hook roda em **modo aviso** por padrão: mostra os achados dos arquivos preparados e deixa o commit passar. Defina `GTAUDIT_HOOK_ENFORCE=1` para bloquear e `GTAUDIT_FAIL_ON` para escolher a gravidade de corte.

## Auditoria de metadados Git (`git-meta`, desde a v1.1.0)

O `gtaudit git-meta` é uma auditoria separada e somente leitura dos **metadados dos commits**. Os resultados nunca se misturam à auditoria de caracteres dos arquivos.

```bash
gtaudit git-meta                          # intervalo padrão: @{upstream}..HEAD, ou HEAD sem upstream
gtaudit git-meta --range origin/main..HEAD
gtaudit git-meta --message-file .git/COMMIT_EDITMSG    # para um hook commit-msg
```

| Classe | Quando aparece |
|---|---|
| `unexpected_author` / `unexpected_committer` | O e-mail do autor ou do committer não está em `allowed_identities` (ou `allowed_committers`) |
| `unauthorized_coauthor` | Trailer `Co-authored-by:` com endereço não permitido |
| `unauthorized_signoff` | Trailer `Signed-off-by:` com endereço não permitido |
| `unsigned_commit` / `bad_signature` | `require_signed` ligado e commit sem assinatura ou com assinatura expirada; assinatura inválida ou revogada é sempre crítica |
| qualquer classe de caractere | Invisíveis, texto oculto em TAGs ou artefatos de IA **na mensagem do commit** |

As regras vêm de uma seção opcional `"git"` no `.gtaudit.json`. As identidades são e-mails ou padrões glob, e `Nome <email>` também é aceito:

```json
{
  "git": {
    "allowed_identities": ["voce@exemplo.com", "*@sua-empresa.com"],
    "allowed_committers": ["noreply@github.com"],
    "allowed_coauthors": [],
    "allowed_signoffs": [],
    "require_signed": false
  }
}
```

**Sem a seção `"git"`, as identidades não são julgadas.** Coautorias e sign-offs são metadados legítimos do Git, por isso aparecem só como `info`, e apenas os caracteres ocultos nas mensagens mantêm a gravidade normal.

O hook opcional `hooks/commit-msg` verifica cada mensagem antes de o commit existir. Como o pre-commit, ele começa em modo aviso, e `GTAUDIT_HOOK_ENFORCE=1` faz ele bloquear. No CI, use `gtaudit git-meta --range <base>..HEAD`.

O comando só lê `git log` e `git var`. Ele nunca reescreve histórico, nunca altera configuração e nunca assina nada.

## Integração com agentes de IA

Há um só núcleo (`gtaudit`), e cada integração apenas o invoca.

| Agente | Arquivo | Instalação |
|---|---|---|
| Claude Code | [`SKILL.md`](SKILL.md) | Copiar para `~/.claude/skills/gouveatech-code-audit/SKILL.md` |
| OpenAI Codex | [`integrations/codex/`](integrations/codex/) | Copiar o `SKILL.md` para `~/.codex/skills/gouveatech-code-audit/`, ou colar o `AGENTS.snippet.md` no seu `AGENTS.md` |
| Gemini CLI | [`integrations/gemini/`](integrations/gemini/) | Copiar `commands/gtaudit.toml` para `~/.gemini/commands/`, o que cria o comando `/gtaudit` |

Todas as integrações chamam o comando `gtaudit`. Se você roda a partir de um clone, troque por `python /caminho/para/gtaudit.py`.

## Limitações conhecidas

- O lexer de contexto é conservador e heurístico, não um parser completo. Construções ambíguas podem ser classificadas com imprecisão: regex JS logo após `)`, interpolação aninhada em template literal, heredoc PHP incomum. Isso afeta só a gravidade, porque a correção também exige comentário ou prosa e é revalidada.
- Depois de uma correção, há validação semântica para Python, JSON e PHP. JS/TS, CSS, SQL, shell e PowerShell passam só pela verificação estrutural do lexer.
- Markdown é tratado como prosa. Blocos cercados e código inline são "código em documentação" e nunca são corrigidos.
- Arquivos que não são UTF-8 (cp1252, por exemplo) aparecem na lista, mas não são analisados.
- A detecção de homóglifos cobre as letras cirílicas e gregas mais confundíveis com o latino (subconjunto de UTS #39), não todos os confusables Unicode.
- Marca d'água estatística de IA não é detectável por análise de caracteres e está fora do escopo.

## Segurança

- Funciona totalmente offline. Os únicos programas externos que pode executar são o `git` (comandos de leitura) e o `php` (comparação de tokens no `fix`).
- O `scan` nunca grava. O `fix --apply` só grava depois de mostrar o diff e provar a segurança, e guarda backup.
- O texto oculto decodificado (`unicode_tag`) é exibido como dado e nunca executado. Os agentes que usam a ferramenta são orientados a tratá-lo como conteúdo não confiável.
- Para relatar uma vulnerabilidade, veja o [SECURITY.md](SECURITY.md).

## Testes

```bash
python -m unittest discover -s tests -v
```

Os 51 testes criam arquivos e repositórios Git sintéticos em pastas temporárias. Os caracteres especiais são gerados com `chr()`, para que o código dos testes continue limpo, e o CI também audita o próprio projeto. As imagens acima são regeneradas com `python scripts/render_demo.py` a partir da demonstração sintética em [`examples/`](examples/).

## Licença e créditos

- **Licença:** [MIT](LICENSE). Copyright (c) 2026 Angelo Gouvêa.
- **Referência estudada:** [watermarks-remover](https://github.com/guillaumemeyer/watermarks-remover) (MIT), para a classificação de caracteres invisíveis. Nenhum código foi copiado; veja o [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
- **Padrões:** Unicode UAX #9, UTS #39, TUS capítulo 23 e a pesquisa Trojan Source (CVE-2021-42574).

## Sobre a GouveaTech

O GouveaTech Code Audit é desenvolvido e mantido pela **GouveaTech**, empresa brasileira de software. É a ferramenta que usamos para manter nosso próprio código limpo e sob nosso controle, e agora a compartilhamos com a comunidade.

- GitHub: [github.com/gouveatech](https://github.com/gouveatech)
- Contribuições são bem-vindas: veja o [CONTRIBUTING.md](CONTRIBUTING.md).
