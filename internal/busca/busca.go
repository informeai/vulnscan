// Package busca monta documentos buscáveis a partir do índice local
// (OSV, KEV, NVD e um catálogo CWE embutido), mantém os embeddings
// desses documentos em idx.Vetores e responde perguntas por similaridade
// vetorial — com fallback lexical BM25 em Go puro quando não há vetores
// ou o endpoint de embedding não responde. A busca lexical não depende
// de modelo nenhum: sem Ollama de pé, o vulnscan continua respondendo,
// só que por palavra-chave em vez de significado.
package busca

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"unicode"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/modelo"
)

// Documento é uma unidade buscável. Texto concentra tudo o que entra no
// embedding e na busca lexical (inclusive o título/nome), para o hash do
// texto bastar para detectar mudança.
type Documento struct {
	ID     string // estável: "osv:<eco>:<id>", "kev:<CVE>", "nvd:<CVE>", "cwe:CWE-79"
	Titulo string
	Texto  string
	Fonte  string // "osv-<eco>", "kev", "nvd", "cwe"
}

// Documentos deriva os documentos do índice, em ordem determinística
// (por ID). O catálogo CWE entra sempre, mesmo sem coleta nenhuma.
func Documentos(idx *indice.Indice) []Documento {
	var docs []Documento
	if idx != nil {
		for eco, registros := range idx.OSV {
			for _, r := range registros {
				var pacotes []string
				for _, a := range r.Afetados {
					pacotes = append(pacotes, a.Pacote)
				}
				partes := []string{r.ID, strings.Join(r.Aliases, " "), r.Resumo,
					"ecossistema " + eco, "pacotes " + strings.Join(pacotes, " ")}
				titulo := r.ID
				if r.Resumo != "" {
					titulo = r.ID + " — " + r.Resumo
				}
				docs = append(docs, Documento{
					ID:     "osv:" + eco + ":" + r.ID,
					Titulo: titulo,
					Texto:  strings.Join(partesNaoVazias(partes), ". "),
					Fonte:  "osv-" + eco,
				})
			}
		}
		for _, e := range idx.KEV {
			partes := []string{e.CVE, e.Nome, e.Vendor, e.Produto,
				"vulnerabilidade explorada conhecida CISA KEV"}
			if e.Ransomware != "" && !strings.EqualFold(e.Ransomware, "Unknown") {
				partes = append(partes, "uso em ransomware: "+e.Ransomware)
			}
			titulo := e.CVE
			if e.Nome != "" {
				titulo = e.CVE + " — " + e.Nome
			}
			docs = append(docs, Documento{
				ID:     "kev:" + e.CVE,
				Titulo: titulo,
				Texto:  strings.Join(partesNaoVazias(partes), ". "),
				Fonte:  "kev",
			})
		}
		for _, f := range idx.NVD {
			partes := []string{f.ID, f.Descricao, strings.Join(f.CWEs, " ")}
			if f.Severidade != "" {
				partes = append(partes, "severidade "+f.Severidade)
			}
			docs = append(docs, Documento{
				ID:     "nvd:" + f.ID,
				Titulo: f.ID,
				Texto:  strings.Join(partesNaoVazias(partes), ". "),
				Fonte:  "nvd",
			})
		}
	}
	for _, c := range catalogoCWE {
		docs = append(docs, Documento{
			ID:     "cwe:" + c.id,
			Titulo: c.id + " " + c.nome,
			Texto:  c.id + " " + c.nome + ". " + c.descricao,
			Fonte:  "cwe",
		})
	}
	sort.Slice(docs, func(i, j int) bool { return docs[i].ID < docs[j].ID })
	return docs
}

func partesNaoVazias(partes []string) []string {
	var out []string
	for _, p := range partes {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return out
}

// tamanhoLote limita quantos textos vão por chamada de Embed, para a
// API compatível com OpenAI não receber um input gigante de uma vez
// (no Ollama o cliente já chama um a um por dentro).
const tamanhoLote = 64

// Indexar vetoriza os documentos cujo texto mudou (hash) ou cujo vetor
// foi gerado por outro modelo de embedding, persiste em idx.Vetores +
// idx.Salvar() e remove vetores de documentos que sumiram. Devolve
// quantos documentos foram (re)vetorizados nesta chamada — rodar de novo
// sem mudança devolve 0 e não chama o endpoint.
//
// Se o endpoint de embedding não responder, devolve erro claro e não
// toca nos vetores antigos (nem apaga, nem salva parcial): quem chama
// decide se segue só com a busca lexical. Com idx.Dir vazio, só atualiza
// a memória, sem persistir.
func Indexar(idx *indice.Indice, cliente modelo.Config) (int, error) {
	if idx == nil {
		return 0, fmt.Errorf("índice nulo")
	}
	if idx.Vetores == nil {
		idx.Vetores = map[string]indice.Vetor{}
	}
	docs := Documentos(idx)
	modeloEmb := cliente.ModeloEmbeddingEfetivo()

	var pendentes []Documento
	vivos := make(map[string]bool, len(docs))
	for _, d := range docs {
		vivos[d.ID] = true
		atual, ok := idx.Vetores[d.ID]
		if !ok || atual.Hash != indice.HashRegistro([]byte(d.Texto)) || atual.Modelo != modeloEmb {
			pendentes = append(pendentes, d)
		}
	}

	// Vetoriza tudo antes de tocar no índice: se o endpoint cair no meio,
	// os vetores antigos ficam intactos.
	novos := make(map[string]indice.Vetor, len(pendentes))
	for inicio := 0; inicio < len(pendentes); inicio += tamanhoLote {
		fim := min(inicio+tamanhoLote, len(pendentes))
		lote := pendentes[inicio:fim]
		textos := make([]string, len(lote))
		for i, d := range lote {
			textos[i] = d.Texto
		}
		vetores, err := cliente.Embed(textos)
		if err != nil {
			return 0, fmt.Errorf("indexação vetorial interrompida (%d documentos pendentes): %w",
				len(pendentes), err)
		}
		if len(vetores) != len(lote) {
			return 0, fmt.Errorf("indexação vetorial: endpoint devolveu %d vetores para %d documentos",
				len(vetores), len(lote))
		}
		for i, d := range lote {
			if len(vetores[i]) == 0 {
				return 0, fmt.Errorf("indexação vetorial: vetor vazio para %s", d.ID)
			}
			novos[d.ID] = indice.Vetor{
				Hash:    indice.HashRegistro([]byte(d.Texto)),
				Modelo:  modeloEmb,
				Valores: vetores[i],
			}
		}
	}

	mudou := len(novos) > 0
	for id, v := range novos {
		idx.Vetores[id] = v
	}
	for id := range idx.Vetores {
		if !vivos[id] {
			delete(idx.Vetores, id)
			mudou = true
		}
	}
	if mudou && idx.Dir != "" {
		if err := idx.Salvar(); err != nil {
			return len(novos), fmt.Errorf("salvar vetores no índice: %w", err)
		}
	}
	return len(novos), nil
}

// Resultado é um documento encontrado, com score em [0,1] (maior =
// mais relevante) e a via que o encontrou: "vetorial" ou "lexical".
type Resultado struct {
	Documento
	Score float64
	Via   string
}

// Buscar responde à pergunta com os k documentos mais relevantes
// (k <= 0 usa 10), ordenados por score decrescente.
//
// Tenta primeiro a via vetorial: embedding da pergunta + cosseno sobre
// os vetores já existentes em idx.Vetores (não indexa nada aqui — quem
// chama roda Indexar antes, se quiser). Só contam vetores atuais: hash
// batendo com o texto de hoje e mesmo modelo de embedding configurado;
// vetor velho ou de outro modelo é ignorado. Se não houver vetor válido
// ou o endpoint falhar, cai para a busca lexical BM25 sobre os mesmos
// documentos — por isso Buscar praticamente não devolve erro (só índice
// nulo); a via usada vai em Resultado.Via.
func Buscar(idx *indice.Indice, pergunta string, k int, cliente modelo.Config) ([]Resultado, error) {
	if idx == nil {
		return nil, fmt.Errorf("índice nulo")
	}
	if k <= 0 {
		k = 10
	}
	docs := Documentos(idx)

	if resultados, ok := buscarVetorial(idx, docs, pergunta, cliente); ok && len(resultados) > 0 {
		return limitar(resultados, k), nil
	}
	return limitar(buscarLexical(docs, pergunta), k), nil
}

func limitar(resultados []Resultado, k int) []Resultado {
	if len(resultados) > k {
		return resultados[:k]
	}
	return resultados
}

// buscarVetorial devolve ok=false quando não há vetor válido ou o
// endpoint de embedding falha (o chamador cai para o lexical).
func buscarVetorial(idx *indice.Indice, docs []Documento, pergunta string, cliente modelo.Config) ([]Resultado, bool) {
	modeloEmb := cliente.ModeloEmbeddingEfetivo()
	type candidato struct {
		doc   Documento
		vetor []float32
	}
	var candidatos []candidato
	for _, d := range docs {
		v, ok := idx.Vetores[d.ID]
		if !ok || v.Modelo != modeloEmb || v.Hash != indice.HashRegistro([]byte(d.Texto)) || len(v.Valores) == 0 {
			continue
		}
		candidatos = append(candidatos, candidato{d, v.Valores})
	}
	if len(candidatos) == 0 {
		return nil, false
	}
	vetores, err := cliente.Embed([]string{pergunta})
	if err != nil || len(vetores) != 1 || len(vetores[0]) == 0 {
		return nil, false
	}
	perguntaVetor := vetores[0]

	var resultados []Resultado
	for _, c := range candidatos {
		if len(c.vetor) != len(perguntaVetor) {
			continue // dimensão de outro modelo: não comparável
		}
		score := cosseno(perguntaVetor, c.vetor)
		if score <= 0 {
			continue
		}
		resultados = append(resultados, Resultado{Documento: c.doc, Score: score, Via: "vetorial"})
	}
	ordenar(resultados)
	return resultados, true
}

func cosseno(a, b []float32) float64 {
	var produto, normaA, normaB float64
	for i := range a {
		produto += float64(a[i]) * float64(b[i])
		normaA += float64(a[i]) * float64(a[i])
		normaB += float64(b[i]) * float64(b[i])
	}
	if normaA == 0 || normaB == 0 {
		return 0
	}
	s := produto / (math.Sqrt(normaA) * math.Sqrt(normaB))
	if s < 0 {
		return 0
	}
	if s > 1 {
		return 1
	}
	return s
}

func ordenar(resultados []Resultado) {
	sort.Slice(resultados, func(i, j int) bool {
		if resultados[i].Score != resultados[j].Score {
			return resultados[i].Score > resultados[j].Score
		}
		return resultados[i].ID < resultados[j].ID
	})
}

// buscarLexical é BM25 clássico (k1=1.2, b=0.75) sobre título+texto,
// com score normalizado pelo maior score da consulta (topo = 1.0).
func buscarLexical(docs []Documento, pergunta string) []Resultado {
	termos := tokensUnicos(pergunta)
	if len(termos) == 0 || len(docs) == 0 {
		return nil
	}
	docsTokens := make([][]string, len(docs))
	frequenciaDoc := map[string]int{}
	totalTokens := 0
	for i, d := range docs {
		toks := tokenizar(d.Titulo + " " + d.Texto)
		docsTokens[i] = toks
		totalTokens += len(toks)
		vistos := map[string]bool{}
		for _, t := range toks {
			if !vistos[t] {
				vistos[t] = true
				frequenciaDoc[t]++
			}
		}
	}
	media := float64(totalTokens) / float64(len(docs))
	if media == 0 {
		return nil
	}
	const k1, b = 1.2, 0.75
	n := float64(len(docs))

	var resultados []Resultado
	maior := 0.0
	for i, d := range docs {
		freq := map[string]int{}
		for _, t := range docsTokens[i] {
			freq[t]++
		}
		score := 0.0
		for _, termo := range termos {
			f := float64(freq[termo])
			if f == 0 {
				continue
			}
			df := float64(frequenciaDoc[termo])
			idf := math.Log(1 + (n-df+0.5)/(df+0.5))
			score += idf * (f * (k1 + 1)) / (f + k1*(1-b+b*float64(len(docsTokens[i]))/media))
		}
		if score > 0 {
			resultados = append(resultados, Resultado{Documento: d, Score: score, Via: "lexical"})
			if score > maior {
				maior = score
			}
		}
	}
	if maior > 0 {
		for i := range resultados {
			resultados[i].Score /= maior
		}
	}
	ordenar(resultados)
	return resultados
}

// tokenizar quebra em palavras minúsculas sem acento, descartando
// stopwords pt/en e tokens de 1 caractere (números ficam: "79", "2024").
func tokenizar(texto string) []string {
	var tokens []string
	var atual strings.Builder
	flush := func() {
		if atual.Len() == 0 {
			return
		}
		t := atual.String()
		atual.Reset()
		if len(t) >= 2 && !stopwords[t] {
			tokens = append(tokens, t)
		}
	}
	for _, r := range texto {
		r = semAcento(unicode.ToLower(r))
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			atual.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return tokens
}

func tokensUnicos(texto string) []string {
	vistos := map[string]bool{}
	var out []string
	for _, t := range tokenizar(texto) {
		if !vistos[t] {
			vistos[t] = true
			out = append(out, t)
		}
	}
	return out
}

// semAcento mapeia letras latinas acentuadas comuns (pt/en/es) para a
// forma sem acento, sem depender de golang.org/x/text.
func semAcento(r rune) rune {
	switch r {
	case 'á', 'à', 'â', 'ã', 'ä', 'å':
		return 'a'
	case 'é', 'è', 'ê', 'ë':
		return 'e'
	case 'í', 'ì', 'î', 'ï':
		return 'i'
	case 'ó', 'ò', 'ô', 'õ', 'ö':
		return 'o'
	case 'ú', 'ù', 'û', 'ü':
		return 'u'
	case 'ç':
		return 'c'
	case 'ñ':
		return 'n'
	case 'ý', 'ÿ':
		return 'y'
	}
	return r
}

var stopwords = map[string]bool{
	// pt
	"a": true, "ao": true, "aos": true, "as": true, "com": true, "como": true,
	"da": true, "das": true, "de": true, "do": true, "dos": true, "e": true,
	"em": true, "eu": true, "foi": true, "isso": true, "ja": true, "lhe": true,
	"mais": true, "mas": true, "me": true, "mesmo": true, "muito": true,
	"na": true, "nas": true, "nao": true, "no": true, "nos": true, "o": true,
	"os": true, "ou": true, "para": true, "pela": true, "pelo": true,
	"por": true, "qual": true, "que": true, "quem": true, "se": true,
	"sem": true, "ser": true, "seu": true, "sua": true, "tambem": true,
	"tem": true, "um": true, "uma": true, "uns": true, "umas": true,
	// en
	"an": true, "and": true, "are": true, "at": true, "be": true,
	"by": true, "for": true, "from": true, "has": true, "have": true,
	"in": true, "is": true, "it": true, "its": true, "of": true, "on": true,
	"or": true, "that": true, "the": true, "this": true, "to": true,
	"was": true, "were": true, "will": true, "with": true,
}
