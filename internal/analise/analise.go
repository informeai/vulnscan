// Package analise faz análise heurística (SAST leve) de código-fonte:
// regras regex transparentes, linha a linha, sem executar código e sem
// sair da máquina. É um complemento ao scan de dependências, não um
// substituto de revisão manual: não há análise de fluxo de dados
// (taint), então construções em várias linhas ou via variáveis
// intermediárias escapam, e cada achado precisa de confirmação humana.
// A preferência é precisão sobre cobertura: na dúvida, a regra não
// dispara em código limpo comum.
//
// Limites: arquivos de até 512 KB, no máximo 2000 arquivos analisados
// por chamada (o excedente é ignorado), diretórios vendor,
// node_modules, .git, dist, build e target são pulados, links
// simbólicos não são seguidos e linhas só de comentário não disparam.
//
// CWE-434 (upload sem validação) foi omitida de propósito: sem fluxo
// de dados, qualquer regex sobre move_uploaded_file/$_FILES ou
// equivalentes dispararia também quando a validação de extensão/tipo
// está nas linhas vizinhas, gerando ruído em código correto.
package analise

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// AchadoCodigo é um possível problema encontrado numa linha de código.
type AchadoCodigo struct {
	Arquivo string `json:"arquivo"` // caminho relativo ao diretório analisado
	Linha   int    `json:"linha"`   // 1-based
	CWE     string `json:"cwe"`     // ex.: "CWE-89"
	Titulo  string `json:"titulo"`
	Trecho  string `json:"trecho"` // linha original, aparada (máx. 200 runas)
	Regra   string `json:"regra"`  // identificador estável da regra
}

const (
	maxTamanhoArquivo = 512 * 1024
	maxArquivos       = 2000
	maxTrecho         = 200
)

var extensoes = map[string]bool{
	".go": true, ".js": true, ".ts": true, ".jsx": true, ".tsx": true,
	".java": true, ".py": true, ".php": true,
}

var dirsIgnorados = map[string]bool{
	"vendor": true, "node_modules": true, ".git": true,
	"dist": true, "build": true, "target": true,
}

// Analisar percorre dir recursivamente e devolve os achados ordenados
// por arquivo/linha, deduplicados por arquivo+linha+CWE. Erro só se
// dir não existir ou não for diretório; arquivos ilegíveis são pulados.
func Analisar(dir string) ([]AchadoCodigo, error) {
	info, err := os.Stat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s não é um diretório", dir)
	}
	achados := []AchadoCodigo{}
	analisados := 0
	err = filepath.WalkDir(dir, func(caminho string, entrada os.DirEntry, err error) error {
		if err != nil {
			if caminho == dir {
				return err
			}
			return nil // ilegível: pula sem abortar a análise
		}
		if entrada.IsDir() {
			if caminho != dir && dirsIgnorados[entrada.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(entrada.Name()))
		if !extensoes[ext] || entrada.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if analisados >= maxArquivos {
			return filepath.SkipAll
		}
		fi, err := entrada.Info()
		if err != nil || fi.Size() > maxTamanhoArquivo {
			return nil
		}
		dados, err := os.ReadFile(caminho)
		if err != nil || strings.IndexByte(string(dados), 0) >= 0 {
			return nil // ilegível ou binário disfarçado de fonte
		}
		analisados++
		rel, err := filepath.Rel(dir, caminho)
		if err != nil {
			rel = caminho
		}
		achados = append(achados, analisarArquivo(filepath.ToSlash(rel), ext, string(dados))...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	// Deduplica arquivo+linha+CWE e ordena por arquivo/linha/CWE.
	vistos := map[string]bool{}
	unicos := achados[:0]
	for _, a := range achados {
		chave := fmt.Sprintf("%s|%d|%s", a.Arquivo, a.Linha, a.CWE)
		if !vistos[chave] {
			vistos[chave] = true
			unicos = append(unicos, a)
		}
	}
	sort.Slice(unicos, func(i, j int) bool {
		a, b := unicos[i], unicos[j]
		if a.Arquivo != b.Arquivo {
			return a.Arquivo < b.Arquivo
		}
		if a.Linha != b.Linha {
			return a.Linha < b.Linha
		}
		return a.CWE < b.CWE
	})
	return unicos, nil
}

func analisarArquivo(arquivo, ext, conteudo string) []AchadoCodigo {
	var achados []AchadoCodigo
	estado := &estadoComentario{}
	linhas := strings.Split(strings.ReplaceAll(conteudo, "\r\n", "\n"), "\n")
	for i, original := range linhas {
		codigo := limparComentarios(original, ext, estado)
		if strings.TrimSpace(codigo) == "" {
			continue
		}
		for _, r := range regras {
			if r.exts != "" && !strings.Contains(r.exts, ext+" ") {
				continue
			}
			if r.excluir != nil && r.excluir.MatchString(codigo) {
				continue
			}
			for _, p := range r.padroes {
				m := p.re.FindStringSubmatch(codigo)
				if m == nil || (p.ok != nil && !p.ok(codigo, m)) {
					continue
				}
				achados = append(achados, AchadoCodigo{
					Arquivo: arquivo, Linha: i + 1, CWE: r.cwe,
					Titulo: r.titulo, Trecho: trecho(original), Regra: r.nome,
				})
				break // um achado por regra e linha
			}
		}
	}
	return achados
}

func trecho(linha string) string {
	t := strings.TrimSpace(linha)
	if runas := []rune(t); len(runas) > maxTrecho {
		return string(runas[:maxTrecho]) + "…"
	}
	return t
}

// estadoComentario acompanha comentários de bloco /* */ e docstrings
// Python (""" ou ”') entre linhas.
type estadoComentario struct {
	bloco bool
	doc   string
}

// limparComentarios remove comentários de linha (//, # em Python/PHP)
// e de bloco /* */ respeitando strings simples na mesma linha, para
// que comentário não dispare regra. É heurístico: regex literal JS
// contendo // ou apóstrofo em texto JSX podem confundir a remoção,
// mas o pior caso é não remover um comentário, nunca inventar código.
func limparComentarios(linha, ext string, estado *estadoComentario) string {
	if estado.bloco {
		i := strings.Index(linha, "*/")
		if i < 0 {
			return ""
		}
		estado.bloco = false
		linha = linha[i+2:]
	}
	if estado.doc != "" {
		i := strings.Index(linha, estado.doc)
		if i < 0 {
			return ""
		}
		estado.doc = ""
		linha = linha[i+3:]
	}
	if ext == ".py" {
		aparada := strings.TrimSpace(linha)
		for _, marca := range []string{`"""`, "'''"} {
			if strings.HasPrefix(aparada, marca) {
				if resto := aparada[3:]; !strings.Contains(resto, marca) {
					estado.doc = marca
					return ""
				}
				return "" // docstring de uma linha só
			}
		}
	}
	var b strings.Builder
	var aspas byte
	escape := false
	for i := 0; i < len(linha); i++ {
		c := linha[i]
		if aspas != 0 {
			b.WriteByte(c)
			switch {
			case escape:
				escape = false
			case c == '\\' && aspas != '`':
				escape = true
			case c == aspas:
				aspas = 0
			}
			continue
		}
		switch {
		case c == '"' || c == '\'' || c == '`':
			aspas = c
			b.WriteByte(c)
		case c == '/' && i+1 < len(linha) && linha[i+1] == '/' && ext != ".py":
			return b.String()
		case c == '/' && i+1 < len(linha) && linha[i+1] == '*' && ext != ".py":
			// Comentário de bloco: pula até */ ou entra em estado.
			if j := strings.Index(linha[i+2:], "*/"); j >= 0 {
				i += 2 + j + 1 // o i++ do for passa do '/'
			} else {
				estado.bloco = true
				return b.String()
			}
		case c == '#' && (ext == ".py" || ext == ".php"):
			if ext == ".php" && i+1 < len(linha) && linha[i+1] == '[' {
				b.WriteByte(c) // atributo PHP 8 #[...], não comentário
				continue
			}
			return b.String()
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// --- Regras ---
//
// Cada regra documenta o padrão e seu falso positivo típico. Os
// padrões são propositalmente estreitos (precisão > cobertura).

type padrao struct {
	re *regexp.Regexp
	// ok, quando presente, confirma o achado olhando a linha e os
	// grupos capturados (ex.: valor do segredo, contexto de senha).
	ok func(linha string, grupos []string) bool
}

type regra struct {
	cwe, titulo, nome string
	exts              string // ".js .ts " etc.; vazio = todas
	excluir           *regexp.Regexp
	padroes           []padrao
}

func p(expr string) padrao { return padrao{re: regexp.MustCompile(expr)} }

func pf(expr string, ok func(string, []string) bool) padrao {
	return padrao{re: regexp.MustCompile(expr), ok: ok}
}

func excluir(expr string) *regexp.Regexp { return regexp.MustCompile(expr) }

// kwSQL é o núcleo de uma instrução SQL reconhecível numa string.
// Exigir FROM/INTO/SET evita disparar em textos como "SELECT an option".
const kwSQL = `(?:SELECT\s[^"'` + "`" + `]*\bFROM\s|INSERT\s+INTO\s|UPDATE\s+\w+\s+SET\s|DELETE\s+FROM\s)`

var regras = []regra{
	{
		// CWE-89: SQL montado por concatenação, Sprintf/format,
		// f-string, template literal ou interpolação PHP, em chamada
		// de banco ou em literal SQL reconhecível. Query parametrizada
		// ("... WHERE id = ?", id) não dispara.
		// Falso positivo típico: concatenar constante interna confiável
		// (nome de tabela/coluna fixo) ou identificador já validado.
		cwe: "CWE-89", titulo: "Possível SQL injection (query montada por concatenação/formatação)",
		nome: "sql-concatenacao",
		padroes: []padrao{
			p(`(?i)\b(?:Query|QueryRow|Exec|Prepare|query|execute|executemany|executeQuery|executeUpdate|createQuery|prepareStatement)(?:Context)?\s*\(.*(?:["'` + "`" + `]\s*\+|\+\s*["'` + "`" + `]|fmt\.Sprintf\s*\(|String\.format\s*\()`),
			p(`(?i)["'` + "`" + `][^"'` + "`" + `]*` + kwSQL + `[^"'` + "`" + `]*["'` + "`" + `]\s*(?:\+|\.\s*\$)`),
			p(`(?i)fmt\.Sprintf\s*\(\s*"[^"]*` + kwSQL + `[^"]*"\s*,`),
			p(`(?i)String\.format\s*\(\s*"[^"]*` + kwSQL),
			p("(?i)`[^`]*" + kwSQL + "[^`]*\\$\\{"),
			p(`(?i)\bf["'][^"']*` + kwSQL + `[^"']*\{`),
			p(`(?i)["'][^"']*` + kwSQL + `[^"']*["']\s*(?:\.format\s*\(|%\s*\(?\s*\w)`),
			p(`(?i)"[^"]*` + kwSQL + `[^"]*\$[A-Za-z_{]`),
		},
	},
	{
		// CWE-79: HTML montado com dado não-literal sem escape visível
		// na linha (innerHTML, document.write, insertAdjacentHTML,
		// dangerouslySetInnerHTML, template.HTML, mark_safe/Markup,
		// echo de superglobal, resposta HTML formatada em Go/Java).
		// textContent e innerHTML com literal puro não disparam; linha
		// com sanitize/escape/DOMPurify/htmlspecialchars é excluída.
		// Falso positivo típico: dado já escapado antes, em outra linha.
		cwe: "CWE-79", titulo: "Possível XSS (HTML sem escape visível)",
		nome:    "xss-html-sem-escape",
		excluir: excluir(`(?i)DOMPurify|sanitize|escapeHTML|html\.escape|htmlspecialchars|HTMLEscapeString`),
		padroes: []padrao{
			pf(`\.innerHTML\s*\+?=\s*(.+)$`, valorNaoLiteral),
			pf(`\bdocument\.write(?:ln)?\s*\((.*)\)\s*;?\s*$`, valorNaoLiteral),
			pf(`\.insertAdjacentHTML\s*\([^,]+,\s*(.+)\)\s*;?\s*$`, valorNaoLiteral),
			pf(`dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([^}]+)\}\}`, valorNaoLiteral),
			p(`\btemplate\.HTML\s*\(\s*[^"'\s)]`),
			p(`fmt\.Fprintf?\s*\(\s*\w+\s*,\s*"[^"]*<[a-zA-Z][^"]*"\s*(?:,|\+)`),
			p(`\.(?:write|print|println)\s*\(\s*"[^"]*<[a-zA-Z][^"]*"\s*\+`),
			p(`\b(?:mark_safe|Markup)\s*\(\s*(?:f["']|[^"'\s)])`),
			p(`\bHttpResponse\s*\(\s*f["'][^"']*<[a-zA-Z][^"']*\{`),
			p(`(?i)\b(?:echo|print)\b[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b`),
		},
	},
	{
		// CWE-78: comando de shell montado com concatenação/formatação
		// ou shell explícito com dado variável (exec.Command com + ou
		// "sh -c" variável, os.system, subprocess shell=True, exec JS
		// com template/concatenação, Runtime.exec concatenado, funções
		// PHP de shell com concatenação/superglobal). Forma com lista
		// de argumentos (exec.Command("ls", dir)) não dispara.
		// Falso positivo típico: concatenar constante interna confiável.
		cwe: "CWE-78", titulo: "Possível command injection (shell com dado montado)",
		nome: "comando-shell-concatenado",
		padroes: []padrao{
			p(`\bexec\.Command(?:Context)?\s*\(.*(?:\+|fmt\.Sprintf\s*\()`),
			p(`\bexec\.Command(?:Context)?\s*\(\s*"(?:sh|bash|cmd(?:\.exe)?)"\s*,\s*"(?:-c|/C)"\s*,\s*[^"\s)]`),
			p(`\bos\.(?:system|popen)\s*\(\s*(?:f["']|[^"'\s)])`),
			p(`\bsubprocess\.(?:run|call|Popen|check_output|check_call)\s*\(.*shell\s*=\s*True`),
			p("\\bexec(?:Sync)?\\s*\\(\\s*(?:`[^`]*\\$\\{|[\"'][^\"']*[\"']\\s*\\+|\\w+\\s*\\+)"),
			p(`\b(?:spawn|execFile|exec)\w*\s*\(.*shell\s*:\s*true`),
			p(`Runtime\.getRuntime\(\)\.exec\s*\(.*(?:\+|String\.format\s*\()`),
			p(`new\s+ProcessBuilder\s*\(\s*"(?:sh|bash|cmd)"\s*,\s*"(?:-c|/C)"\s*,\s*[^"\s)]`),
			p(`(?i)\b(?:shell_exec|passthru|proc_open|popen|exec|system)\s*\(.*(?:\.\s*\$|\$_(?:GET|POST|REQUEST|COOKIE)|"[^"]*\$[A-Za-z_{])`),
		},
	},
	{
		// CWE-22: abertura de arquivo com entrada do usuário visível na
		// mesma linha (superglobal PHP, req.params/query/body,
		// request.args/form/GET/POST, getParameter, FormValue,
		// URL.Query, mux.Vars). Conservadora de propósito: abrir caminho
		// montado de variável qualquer não dispara. basename/
		// secure_filename/path.Base na linha excluem.
		// Falso positivo típico: entrada já validada contra allowlist
		// em outra linha.
		cwe: "CWE-22", titulo: "Possível path traversal (arquivo aberto com entrada do usuário)",
		nome:    "arquivo-com-entrada-usuario",
		excluir: excluir(`(?i)basename|secure_filename|filepath\.Base|path\.Base`),
		padroes: []padrao{
			p(`(?i)\b(?:os\.Open|os\.ReadFile|ioutil\.ReadFile|os\.Create|fs\.(?:readFile|readFileSync|createReadStream|writeFile)|sendFile|open|fopen|file_get_contents|readfile|new\s+File|FileInputStream|Paths\.get|send_file)\s*\(.*(?:\$_(?:GET|POST|REQUEST|COOKIE|FILES)|req\.(?:params|query|body)|request\.(?:args|form|values|GET|POST|files)|getParameter\s*\(|FormValue\s*\(|URL\.Query\s*\(|mux\.Vars\s*\()`),
			p(`(?i)\b(?:include|require)(?:_once)?\s+\$_(?:GET|POST|REQUEST|COOKIE)\b`),
		},
	},
	{
		// CWE-798: segredo em literal atribuído a nome sugestivo
		// (password/senha/secret/api_key/token/private_key...), define()
		// PHP, Authorization: Bearer literal, chave AWS AKIA... e chave
		// privada embutida. Valor via ambiente (os.Getenv/process.env)
		// não é literal e não dispara; placeholder/exemplo/teste e
		// nomes de campo/rótulo (passwordLabel, apiKeyEnv) são filtrados.
		// Falso positivo típico: valor de exemplo que escapou do filtro.
		cwe: "CWE-798", titulo: "Possível segredo hardcoded no código",
		nome: "segredo-hardcoded",
		padroes: []padrao{
			pf(`(?i)([\w$-]*(?:password|passwd|pwd|senha|secret|segredo|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|access[_-]?key)[\w$-]*)["']?\s*(?::=|[:=])\s*["'`+"`"+`]([^"'`+"`"+`]{4,})["'`+"`"+`]`, segredoOK),
			pf(`(?i)define\s*\(\s*["']([\w-]*(?:password|passwd|pwd|senha|secret|segredo|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|client[_-]?secret|access[_-]?key)[\w-]*)["']\s*,\s*["']([^"']{4,})["']`, segredoOK),
			pf(`(?i)(authorization)["']?\s*[:=]\s*["'`+"`"+`][^"'`+"`"+`]*Bearer\s+([A-Za-z0-9._~+/=-]{8,})`, segredoOK),
			pf(`(?i)(aws[_-]?access[_-]?key)?\b(AKIA[0-9A-Z]{16})\b`, segredoOK),
			pf(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`, segredoOK),
		},
	},
	{
		// CWE-327: MD5/SHA1 só quando a linha fala de senha/credencial
		// (checksum de arquivo não dispara); DES/RC4/ECB sempre; gerador
		// não-criptográfico (Math.random, random.*, math/rand, new
		// Random, rand/mt_rand) só com contexto de token/sessão/OTP/auth.
		// Falso positivo típico: MD5 de senha apenas para compatibilidade
		// com legado já migrado, ou random para embaralhar exibição.
		cwe: "CWE-327", titulo: "Possível criptografia fraca",
		nome: "cripto-fraca",
		padroes: []padrao{
			pf(`(?:\bmd5\.(?:New|Sum)|\bsha1\.(?:New|Sum)|createHash\s*\(\s*["'](?:md5|sha1)["']|hashlib\.(?:md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1)["']|\b(?:md5|sha1)\s*\()`, contextoSenha),
			p(`(?i)(?:\bdes\.NewCipher|Cipher\.getInstance\s*\(\s*"(?:DES|DESede|AES/ECB|RC4)|createCipher(?:iv)?\s*\(\s*["'](?:des|rc4|aes-\d+-ecb)|\bDES\.new\s*\(|openssl_(?:encrypt|decrypt)\s*\([^)]*["'](?:des|rc4))`),
			pf(`(?:Math\.random\s*\(|random\.(?:random|randint|choice)\s*\(|\brand\.(?:Intn|IntN|Int|Float64)\s*\(|new\s+Random\s*\(|\b(?:rand|mt_rand)\s*\()`, contextoToken),
		},
	},
	{
		// CWE-502: desserialização de formato inseguro por natureza
		// (pickle/marshal/dill, yaml.load sem SafeLoader,
		// ObjectInputStream/readObject/XMLDecoder, unserialize PHP/JS,
		// Jackson com default typing). yaml.safe_load não dispara.
		// Falso positivo típico: dado serializado gerado pela própria
		// aplicação e nunca exposto a entrada externa.
		cwe: "CWE-502", titulo: "Possível desserialização insegura",
		nome:    "desserializacao-insegura",
		excluir: excluir(`SafeLoader|safe_load`),
		padroes: []padrao{
			p(`\b(?:pickle|marshal|dill)\.loads?\s*\(`),
			p(`\byaml\.load\s*\(`),
			p(`new\s+ObjectInputStream\s*\(|\.readObject\s*\(|new\s+XMLDecoder\s*\(`),
			p(`(?i)\bunserialize\s*\(`),
			p(`\b(?:enableDefaultTyping|activateDefaultTyping)\s*\(`),
		},
	},
	{
		// CWE-918: requisição HTTP com URL montada por concatenação,
		// formatação ou template/f-string E marcador de entrada do
		// usuário/host/destino visível na linha (req./request.,
		// .params/.query/.body, FormValue, getParameter, superglobal,
		// host/destino/target). Conservadora: fetch(`${API}/users`)
		// com base constante e URL em variável pura não disparam.
		// Allowlist visível na linha exclui.
		// Falso positivo típico: entrada já validada contra allowlist
		// em outra linha.
		cwe: "CWE-918", titulo: "Possível SSRF (URL montada com entrada do usuário)",
		nome:    "ssrf-url-montada",
		excluir: excluir(`(?i)allowlist|whitelist|allowed_hosts|hostsPermitidos`),
		padroes: []padrao{
			pf(`\bhttp\.(?:Get|Post|Head|PostForm)\s*\(.*(?:["']\s*\+|\+\s*["']|fmt\.Sprintf\s*\(|FormValue|URL\.Query)`, ssrfOK),
			pf("\\b(?:fetch|axios\\.(?:get|post|put|request)|https?\\.(?:get|request))\\s*\\(.*(?:\\$\\{|[\"'`]\\s*\\+|\\+\\s*[\"'`]|req\\.(?:params|query|body))", ssrfOK),
			pf(`\b(?:requests|httpx)\.(?:get|post|put|request)\s*\(.*(?:f["']|["']\s*\+|\+\s*["']|request\.)|\burlopen\s*\(.*(?:f["']|\+|request\.)`, ssrfOK),
			pf(`new\s+URL\s*\(.*(?:\+|getParameter)|(?:getForObject|getForEntity|exchange)\s*\(.*(?:\+|getParameter)`, ssrfOK),
			pf(`(?i)(?:file_get_contents|curl_setopt)\s*\(.*["']https?://[^"']*["']\s*\.\s*\$`, ssrfOK),
			pf(`(?i)curl_setopt\s*\(.*\$_(?:GET|POST|REQUEST)`, ssrfOK),
		},
	},
}

// valorNaoLiteral confirma XSS: o grupo 1 é o valor atribuído/passado;
// literal puro ("<b>oi</b>") não é achado, variável/concatenação é.
func valorNaoLiteral(_ string, grupos []string) bool {
	if len(grupos) < 2 {
		return true
	}
	v := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(grupos[1]), ";"))
	if v == "" {
		return false
	}
	if (v[0] == '"' || v[0] == '\'' || v[0] == '`') && !strings.Contains(v, "${") {
		// Literal puro termina na mesma aspa e nada sobra além dela.
		if i := strings.IndexByte(v[1:], v[0]); i >= 0 && strings.TrimSpace(v[i+2:]) == "" {
			return false
		}
	}
	return true
}

var reTesteValor = regexp.MustCompile(`(?:^|[-_ .])(?:test|teste|testing)(?:$|[-_ .0-9])`)

// segredoOK filtra placeholder/exemplo/teste e nomes que apenas
// referenciam um segredo (campo, rótulo, nome da variável de ambiente).
// Grupo 1 = nome, grupo 2 = valor literal (quando existem).
func segredoOK(_ string, grupos []string) bool {
	if len(grupos) < 3 {
		return true // ex.: chave privada embutida, sem grupos
	}
	nome := strings.ToLower(grupos[1])
	for _, marca := range []string{"field", "label", "placeholder", "hint", "prompt", "env", "varname", "header", "question", "pergunta"} {
		if strings.Contains(nome, marca) {
			return false
		}
	}
	if strings.HasSuffix(nome, "name") || strings.HasSuffix(nome, "type") {
		return false
	}
	valor := strings.TrimSpace(grupos[2])
	baixo := strings.ToLower(valor)
	if len(valor) < 4 {
		return false
	}
	switch baixo {
	case "password", "passwd", "senha", "secret", "segredo", "token",
		"api_key", "apikey", "api-key", "null", "undefined", "none", "true", "false":
		return false
	}
	for _, marca := range []string{
		"example", "exemplo", "placeholder", "changeme", "change-me",
		"your-", "your_", "seu-", "sua-", "insert-", "replace-me",
		"todo", "dummy", "sample", "fake", "xxxx", "****", "${", "{{", "<", ">",
	} {
		if strings.Contains(baixo, marca) {
			return false
		}
	}
	return !reTesteValor.MatchString(baixo)
}

func contextoSenha(linha string, _ []string) bool {
	baixo := strings.ToLower(linha)
	for _, marca := range []string{"password", "passwd", "senha", "pwd", "credencial", "credential"} {
		if strings.Contains(baixo, marca) {
			return true
		}
	}
	return false
}

var (
	reSSRFEntrada = regexp.MustCompile(`(?i)(?:req\.|request[.\[]|\.(?:params|query|body)\b|formvalue|getparameter|\$_(?:get|post|request)|\binput\b|entrada|url(?:usuario|user|entrada|input|destino))`)
	// host como identificador (host, hostDestino, urlHost), sem casar
	// "localhost" dentro de uma URL literal.
	reSSRFHost = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])host\w*|[a-z]Host\b|destino|target`)
)

// ssrfOK exige marcador de entrada do usuário ou de host/destino na
// linha, para não disparar em fetch com base constante da aplicação.
func ssrfOK(linha string, _ []string) bool {
	return reSSRFEntrada.MatchString(linha) || reSSRFHost.MatchString(linha)
}

func contextoToken(linha string, _ []string) bool {
	baixo := strings.ToLower(linha)
	for _, marca := range []string{"token", "senha", "password", "secret", "sess", "otp", "auth"} {
		if strings.Contains(baixo, marca) {
			return true
		}
	}
	return false
}
