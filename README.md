# vulnscan
Utility for collect data vulnerabilities.

Utilitário Go de **identificação defensiva de vulnerabilidades** nas
dependências dos seus projetos, usando só dados públicos — o espelho
defensivo do que atacantes coletam das mesmas fontes. Roda na sua
máquina, offline depois de coletar, e **nada do projeto sai da máquina**.

Um binário único, zero dependências externas (nem SQLite/cgo: o índice é
arquivo próprio JSON/gob com escrita atômica), leve para máquina simples.

## Como compilar e rodar

Requer Go 1.23+.

```bash
go build -o vulnscan ./cmd/vulnscan

./vulnscan coletar                 # primeira vez baixa; depois só o diff
./vulnscan coletar --nvd           # inclui a ficha completa do NVD (incremental)
./vulnscan escanear ./meu-projeto  # relatório priorizado (manifestos e .jar)
./vulnscan escanear ./meu-projeto --json
./vulnscan explicar ./meu-projeto  # modelo local explica/prioriza os achados
./vulnscan perguntar "o que sabemos sobre injeção SQL?"
./vulnscan analisar ./meu-projeto  # regras CWE no código + revisão do modelo
./vulnscan alertas ./meu-projeto   # o que mudou na última coleta e afeta o projeto
./vulnscan cve CVE-2023-45288      # ficha local (NVD) + KEV/EPSS
./vulnscan status                  # fontes, contagens, diff da última coleta
```

Opções: `--dados DIR` aponta outro diretório de índice (padrão: pasta de
configuração do usuário, `vulnscan/`); `coletar --ecossistemas ...` escolhe
os ecossistemas do OSV (padrão leve `Go,npm,PyPI`; aceita apelidos como
`java`, `rust`, `php`, `flutter` e o valor `todos`).

## Ecossistemas e manifestos

| Ecossistema (OSV) | Linguagem | Manifesto lido no scan |
|---|---|---|
| Go | Go | `go.mod` |
| npm | JavaScript/TypeScript — **inclui React** (`react`, `react-dom` são pacotes npm comuns) | `package-lock.json`, senão `package.json` |
| PyPI | Python | coleta disponível; manifesto ainda não lido |
| Maven | Java/Kotlin | `gradle.lockfile`, senão `pom.xml` (propriedades `${...}` simples resolvidas) |
| NuGet | .NET/C# | `packages.lock.json`, senão `*.csproj` |
| crates.io | Rust | `Cargo.lock`, senão `Cargo.toml` |
| RubyGems | Ruby | `Gemfile.lock` |
| Packagist | PHP | `composer.lock`, senão `composer.json` |
| Pub | Dart/Flutter | `pubspec.lock`, senão `pubspec.yaml` |
| Hex | Elixir | `mix.lock` |

Lock tem versão exata; manifesto sem lock declara faixa — a versão base é
usada e o achado nasce marcado **incerto**. Se o projeto tem manifesto de
um ecossistema que não foi coletado, o relatório **avisa** e sugere o
comando de coleta, em vez de silenciar.

Tamanhos da primeira coleta (medidos em 25 dez 2026, `all.zip` do OSV):
Pub ~26 KB (14 registros) e Hex ~1,5 MB são pequenos; NuGet ~2,9 MB,
crates.io ~4,2 MB, RubyGems ~5,5 MB, Maven ~10,9 MB, Packagist ~11,6 MB,
Go ~13,4 MB, PyPI ~39 MB; npm é o maior (centenas de milhares de
registros). Por isso o padrão é leve e `--ecossistemas todos` avisa antes.
Depois da primeira, toda coleta é só o diff.

## Arquitetura: dados vivos → busca → modelo local

1. **Dados vivos** — o coletor incremental mantém o índice local
   atualizado (OSV, KEV, EPSS e, com `--nvd`, a ficha completa do NVD).
   É a memória factual; CVE novo entra na coleta seguinte, sem retreinar
   nada.
2. **Busca exata + semântica** — pacote/versão/CVE/KEV/EPSS são consulta
   estruturada no índice. Para pergunta por significado ("falha de
   injeção em consulta" achar "SQL injection"), os textos do índice
   (OSV/KEV/NVD + catálogo CWE embutido) são vetorizados por um modelo de
   embedding **local** (padrão pensado para multilingual-e5-small) e
   guardados junto ao índice, re-vetorizando só o documento cujo hash
   mudou. Sem servidor de embedding, a busca cai para um fallback
   lexical próprio (BM25 em Go puro) — funciona offline, mas não é
   equivalente ao semântico.
3. **Modelo especialista local** — `explicar`, `perguntar` e `analisar`
   chamam um modelo pequeno rodando na sua máquina/rede (Ollama ou
   servidor OpenAI-compatível; padrão `qwen2.5-coder:3b` em
   `http://localhost:11434`). Ele não "sabe de cor": recebe os achados e
   os trechos buscados no índice e responde citando CVE/KEV/EPSS/CWE.
   Sem modelo no ar, o erro é acionável e `--sem-modelo` mostra só o
   contexto/trechos. Nada do projeto sai da máquina/rede local.

### Subir os modelos (Ollama)

```bash
ollama pull qwen2.5-coder:3b   # chat/código, ~2 GB quantizado: cabe em 4 GB de RAM
ollama serve                   # http://localhost:11434
# embedding: baixe um modelo de embedding multilíngue disponível no seu
# servidor e aponte com --embedding-modelo (o padrão é multilingual-e5-small,
# que pode não existir no Ollama — use o equivalente que você baixar)
./vulnscan explicar ./meu-projeto
./vulnscan perguntar "injeção SQL" --embedding-modelo <seu-modelo-de-embedding>
```

Alternativa: llama.cpp (`llama-server`) ou outro servidor
OpenAI-compatível — aponte `--modelo-url http://localhost:8080/v1`.
Flags: `--modelo-url`, `--modelo`, `--embedding-url`,
`--embedding-modelo`, `--sem-modelo`.

Hardware: em 4 GB de RAM, modelo de 3B quantizado + embedding pequeno +
índice rodam juntos (análise em lote, sem pressa). Numa VPS de 8 GB dá
para subir para um modelo de 7–8B quantizado e agendar a coleta.

## O que ele faz

- **Coleta incremental com diff** — a primeira coleta baixa as fontes;
  as seguintes só buscam o que mudou:
  - **CISA KEV** (vulnerabilidades já exploradas de verdade): GET
    condicional com ETag/If-Modified-Since; hash por registro decide
    novo/atualizado/removido/inalterado.
  - **EPSS** (probabilidade de exploração, FIRST): CSV diário; se o
    `score_date` é o mesmo, nada é reprocessado; diff por CVE.
  - **OSV.dev** por ecossistema (Go, npm, PyPI, Maven, NuGet, crates.io,
    RubyGems, Packagist, Pub, Hex): primeira coleta via
    `all.zip` do ecossistema; depois, o `modified_id.csv` diz quais
    registros mudaram e só esses são baixados, um a um; registro que
    some da lista é removido do índice.
  - Cada coleta imprime o diff por fonte (novos/atualizados/removidos/
    inalterados) e grava atomicamente (tmp + rename), com trava contra
    coleta concorrente.
- **Scan local** — lê os manifestos da tabela acima (React via npm) e
  também diretórios com **`.jar`** (ex.: `WEB-INF/lib` de aplicação
  Java/Maker publicada): coordenada exata de
  `META-INF/maven/**/pom.properties`, senão manifesto/nome do arquivo
  como incerto, e jar sem versão entra marcado — nunca some. Cruza com o
  ecossistema Maven do índice,
  cruza pacote+versão com as faixas afetadas do OSV e enriquece cada
  achado com KEV (explorado) e EPSS. Relatório priorizado:
  **CRÍTICO** (KEV ou EPSS ≥ 0,5), **ALTO** (≥ 0,1), **MÉDIO** (≥ 0,01),
  **BAIXO**, com CVE/GHSA e versão corrigida quando a fonte informa.
  Comparação de versões semver própria (prefixo `v`, pré-release);
  faixa complexa demais (ex.: só GIT) vira achado **incerto** marcado,
  nunca precisão fingida. Mesmo CVE vindo de registros GO-/GHSA-
  diferentes é deduplicado.

## Fontes (públicas, sem chave)

| Fonte | O quê | Endpoint |
|---|---|---|
| CISA KEV | explorado de verdade | `cisa.gov/.../known_exploited_vulnerabilities.json` |
| EPSS (FIRST) | probabilidade de exploração | `epss.cyentia.com/epss_scores-current.csv.gz` |
| OSV.dev | faixas afetadas por pacote/versão | `osv-vulnerabilities.storage.googleapis.com/<eco>/` |
| NVD (opcional, `--nvd`) | ficha completa do CVE: descrição, CVSS, CWE, referências | `services.nvd.nist.gov/rest/json/cves/2.0` |

A coleta NVD é incremental por data de modificação (primeira janela:
últimos 30 dias de modificados; a base completa tem 300 mil+ CVEs e sem
chave levaria muito tempo — por isso não é baixada). Sem chave, o limite
público pede pausa de ~6 s entre requisições (com chave gratuita na
variável `NVD_API_KEY`, ~0,6 s; a chave nunca é gravada). Janela inicial
típica: milhares de CVEs, pausas somando menos de um minuto; coletas
diárias seguintes são segundos. CVE antigo fora da janela inicial não
entra na ficha local — `vulnscan cve` diz isso claramente.

Dados públicos dos respectivos mantenedores; respeite os termos de uso
de cada fonte. O vulnscan só lê e indexa localmente.

## Privacidade

A coleta baixa dados públicos. O scan é 100% local e offline: nomes e
versões das suas dependências nunca são enviados a ninguém. Os comandos
com modelo falam só com o servidor **local** que você apontar
(`--modelo-url`); código e achados não saem da sua máquina/rede.

## Limitações honestas

- Dependências declaradas nos manifestos da tabela e `.jar` publicados.
  A análise de código (`analisar`) é **heurística** por regras CWE
  transparentes, linha a linha, sem fluxo de dados: gera falso positivo,
  perde construção em várias linhas e não prova vulnerabilidade — é
  triagem para revisão manual, com o modelo local ajudando a filtrar.
- Modelo pequeno **erra**: explicação é apoio, não veredito. Ele recebe
  instrução de usar só o contexto e citar IDs, mas confira o achado no
  relatório do `escanear` antes de agir.
- Busca semântica depende do servidor de embedding local; sem ele, o
  fallback lexical (BM25) não entende sinônimo/tradução como o vetor.
  Vetorizar um OSV grande pela primeira vez via Ollama (um texto por
  requisição) demora; depois é incremental por hash.
- NVD sem chave é lento e a janela inicial é de 30 dias de modificados;
  ficha de CVE antigo pode não estar no índice local.
- Faixas de versão muito complexas ou só-GIT geram achado incerto.
- Manifesto sem lock usa a versão base da faixa declarada
  (`^1.5.0` → 1.5.0) e marca incerteza; com lock, usa a versão
  resolvida (mais fiel). Propriedade de `pom.xml` não resolvível e
  versão gerenciada fora do arquivo também viram incerteza.
- Primeira coleta do npm baixa um zip grande (centenas de milhares de
  registros); use `--ecossistemas Go` se só precisa de Go.
- PyPI é coletável, mas `requirements.txt`/`pyproject.toml` ainda não
  são lidos no scan.

## Roadmap

1. Ajuste fino leve (LoRA) do modelo especialista com exemplos reais de
   uso (achados + explicação ideal, código vulnerável/corrigido por CWE),
   depois que houver uso de verdade — comportamento/formato, não
   conhecimento, que continua vindo do índice.
2. Manifesto Python (`requirements.txt`/`pyproject.toml`), jars aninhados
   (ex.: `BOOT-INF/lib` do Spring Boot) e mais ecossistemas do OSV
   conforme a demanda.
3. Coleta agendada na VPS + alerta automático do diff (hoje `alertas` é
   sob demanda).

## Testes

```bash
go test ./...
```

Fixtures locais (httptest) cobrem coleta inicial, segunda coleta sem
mudança (304 → zero gravações), diff com novo/atualizado/removido,
download só do registro OSV que mudou, scan priorizado de go.mod e
package.json, parse de todos os manifestos, React via npm, aviso de
ecossistema não coletado, validação de `--ecossistemas`, comparação de
versões, erro sem índice, busca vetorial com embeddings falsos e
fallback lexical, indexação incremental de vetores por hash, cliente de
modelo falso (Ollama e OpenAI-compatível) com erro acionável, análise de
código vulnerável e limpo, alertas pelo diff, scan de `.jar` (com
`pom.properties`, pelo nome e sem versão) e coleta NVD paginada/
incremental com backoff.
