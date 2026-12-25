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
./vulnscan escanear ./meu-projeto  # relatório priorizado
./vulnscan escanear ./meu-projeto --json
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
- **Scan local** — lê os manifestos da tabela acima (React via npm),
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

Dados públicos dos respectivos mantenedores; respeite os termos de uso
de cada fonte. O vulnscan só lê e indexa localmente.

## Privacidade

A coleta baixa dados públicos. O scan é 100% local e offline: nomes e
versões das suas dependências nunca são enviados a ninguém.

## Limitações honestas

- Só **dependências declaradas** nos manifestos da tabela. Não
  analisa o seu código ainda — essa é a próxima peça (modelo especialista
  local consultando este índice).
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

1. Modelo especialista local (pequeno, quantizado) consultando o índice
   para explicar achados e varrer código por padrões CWE.
2. Alerta quando surgir CVE novo (principalmente KEV) em pacote que você
   usa — o histórico de diff da coleta já é a base disso.
3. Manifesto Python (`requirements.txt`/`pyproject.toml`) e mais
   ecossistemas do OSV conforme a demanda.

## Testes

```bash
go test ./...
```

Fixtures locais (httptest) cobrem coleta inicial, segunda coleta sem
mudança (304 → zero gravações), diff com novo/atualizado/removido,
download só do registro OSV que mudou, scan priorizado de go.mod e
package.json, parse de todos os manifestos novos, React via npm, aviso
de ecossistema não coletado, validação de `--ecossistemas`, comparação
de versões e erro sem índice.
