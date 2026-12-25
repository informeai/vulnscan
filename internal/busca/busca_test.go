package busca

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/modelo"
)

// servidorEmbedding falso (formato Ollama): conta chamadas e devolve um
// vetor determinístico a partir do tamanho do texto.
func servidorEmbedding(t *testing.T, chamadas *atomic.Int32) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/embeddings" {
			t.Errorf("caminho = %q", r.URL.Path)
		}
		var corpo struct {
			Prompt string `json:"prompt"`
		}
		json.NewDecoder(r.Body).Decode(&corpo)
		chamadas.Add(1)
		json.NewEncoder(w).Encode(map[string]any{
			"embedding": []float32{float32(len(corpo.Prompt)), 1},
		})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func indiceFixture(dir string) *indice.Indice {
	return &indice.Indice{
		Dir: dir,
		KEV: map[string]indice.EntradaKEV{
			"CVE-2024-0001": {CVE: "CVE-2024-0001", Vendor: "Acme", Produto: "Widget",
				Nome: "Acme Widget Remote Code Execution Vulnerability"},
		},
		OSV: map[string]map[string]indice.RegistroOSV{
			"Go": {"GO-2024-0001": {ID: "GO-2024-0001", Aliases: []string{"CVE-2024-0002"},
				Resumo:   "SQL injection in query builder",
				Afetados: []indice.Afetado{{Pacote: "example.com/query", Ecossistema: "Go"}}}},
		},
		NVD: map[string]indice.FichaCVE{
			"CVE-2024-0003": {ID: "CVE-2024-0003", CWEs: []string{"CWE-79"},
				Descricao: "Improper neutralization allows cross-site scripting via the search field."},
		},
		Vetores: map[string]indice.Vetor{},
	}
}

func TestDocumentosFontes(t *testing.T) {
	docs := Documentos(indiceFixture(""))
	porFonte := map[string]Documento{}
	for _, d := range docs {
		porFonte[d.Fonte] = d
	}
	for _, fonte := range []string{"kev", "osv-Go", "nvd", "cwe"} {
		if _, ok := porFonte[fonte]; !ok {
			t.Fatalf("sem documento da fonte %q em %v", fonte, docs)
		}
	}
	osv := porFonte["osv-Go"]
	if osv.ID != "osv:Go:GO-2024-0001" || !strings.Contains(osv.Texto, "example.com/query") ||
		!strings.Contains(osv.Texto, "CVE-2024-0002") {
		t.Fatalf("doc OSV = %+v", osv)
	}
	if !strings.Contains(porFonte["kev"].Texto, "Acme") {
		t.Fatalf("doc KEV = %+v", porFonte["kev"])
	}
	if !strings.Contains(porFonte["nvd"].Texto, "CWE-79") {
		t.Fatalf("doc NVD = %+v", porFonte["nvd"])
	}
	// Catálogo CWE mínimo esperado.
	ids := map[string]bool{}
	for _, d := range docs {
		ids[d.ID] = true
	}
	for _, id := range []string{"cwe:CWE-79", "cwe:CWE-89", "cwe:CWE-918", "cwe:CWE-639", "cwe:CWE-502"} {
		if !ids[id] {
			t.Fatalf("catálogo sem %s", id)
		}
	}
}

func TestIndexarIncremental(t *testing.T) {
	var chamadas atomic.Int32
	srv := servidorEmbedding(t, &chamadas)
	dir := t.TempDir()
	idx := indiceFixture(dir)
	cliente := modelo.Config{URL: srv.URL}

	total := len(Documentos(idx))
	atualizados, err := Indexar(idx, cliente)
	if err != nil {
		t.Fatal(err)
	}
	if atualizados != total || int(chamadas.Load()) != total {
		t.Fatalf("1ª indexação: atualizados=%d chamadas=%d total=%d", atualizados, chamadas.Load(), total)
	}

	// Segunda vez: nada mudou, zero chamadas.
	atualizados, err = Indexar(idx, cliente)
	if err != nil {
		t.Fatal(err)
	}
	if atualizados != 0 || int(chamadas.Load()) != total {
		t.Fatalf("2ª indexação: atualizados=%d chamadas=%d", atualizados, chamadas.Load())
	}

	// Persistiu: reabrir o índice traz os vetores.
	reaberto, err := indice.Abrir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reaberto.Vetores) != total {
		t.Fatalf("vetores persistidos = %d, esperado %d", len(reaberto.Vetores), total)
	}

	// Mudou o texto de um documento: re-vetoriza só ele.
	reg := idx.OSV["Go"]["GO-2024-0001"]
	reg.Resumo = "Path traversal in file download handler"
	idx.OSV["Go"]["GO-2024-0001"] = reg
	atualizados, err = Indexar(idx, cliente)
	if err != nil {
		t.Fatal(err)
	}
	if atualizados != 1 || int(chamadas.Load()) != total+1 {
		t.Fatalf("após mudança: atualizados=%d chamadas=%d", atualizados, chamadas.Load())
	}

	// Documento sumiu: o vetor dele é removido, sem chamar o endpoint.
	delete(idx.OSV["Go"], "GO-2024-0001")
	atualizados, err = Indexar(idx, cliente)
	if err != nil {
		t.Fatal(err)
	}
	if atualizados != 0 {
		t.Fatalf("remoção: atualizados=%d", atualizados)
	}
	if _, ok := idx.Vetores["osv:Go:GO-2024-0001"]; ok {
		t.Fatal("vetor de documento removido continuou no índice")
	}
}

func TestIndexarEndpointForaPreservaVetores(t *testing.T) {
	var chamadas atomic.Int32
	srv := servidorEmbedding(t, &chamadas)
	idx := indiceFixture(t.TempDir())
	if _, err := Indexar(idx, modelo.Config{URL: srv.URL}); err != nil {
		t.Fatal(err)
	}
	antes := len(idx.Vetores)

	// Novo documento + endpoint morto: erro claro, vetores antigos intactos.
	idx.NVD["CVE-2024-9999"] = indice.FichaCVE{ID: "CVE-2024-9999", Descricao: "nova falha"}
	_, err := Indexar(idx, modelo.Config{URL: "http://127.0.0.1:1", Timeout: 2 * time.Second})
	if err == nil || !strings.Contains(err.Error(), "ollama") {
		t.Fatalf("erro = %v", err)
	}
	if len(idx.Vetores) != antes {
		t.Fatalf("vetores = %d, esperado %d (antigos preservados)", len(idx.Vetores), antes)
	}
	if _, ok := idx.Vetores["nvd:CVE-2024-9999"]; ok {
		t.Fatal("documento novo ganhou vetor sem endpoint")
	}
}

func TestBuscarVetorialPerguntaPtDocEn(t *testing.T) {
	idx := indiceFixture("")
	// Vetores de fixture: o doc OSV em inglês ("SQL injection...") fica
	// colado no vetor que o servidor falso devolve para a pergunta em
	// português; todos os outros ficam ortogonais. Lexicalmente a
	// pergunta pt quase não casa com o doc en — quem encontra é o vetor.
	clienteModelo := modelo.Config{}.ModeloEmbeddingEfetivo()
	for _, d := range Documentos(idx) {
		vetor := []float32{0, 1}
		if d.ID == "osv:Go:GO-2024-0001" {
			vetor = []float32{0.99, 0.01}
		}
		idx.Vetores[d.ID] = indice.Vetor{
			Hash: indice.HashRegistro([]byte(d.Texto)), Modelo: clienteModelo, Valores: vetor,
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"embedding": []float32{1, 0}})
	}))
	defer srv.Close()

	resultados, err := Buscar(idx, "injeção de SQL no banco de dados", 3, modelo.Config{URL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	if len(resultados) == 0 || resultados[0].ID != "osv:Go:GO-2024-0001" {
		t.Fatalf("resultados = %+v", resultados)
	}
	if resultados[0].Via != "vetorial" || resultados[0].Score <= 0.9 {
		t.Fatalf("topo = %+v", resultados[0])
	}
}

func TestBuscarFallbackLexicalEndpointCai(t *testing.T) {
	idx := indiceFixture("")
	// Vetores válidos existem, mas o endpoint está morto: cai no lexical.
	clienteModelo := modelo.Config{}.ModeloEmbeddingEfetivo()
	for _, d := range Documentos(idx) {
		idx.Vetores[d.ID] = indice.Vetor{
			Hash: indice.HashRegistro([]byte(d.Texto)), Modelo: clienteModelo,
			Valores: []float32{1, 0},
		}
	}
	morto := modelo.Config{URL: "http://127.0.0.1:1", Timeout: 2 * time.Second}
	resultados, err := Buscar(idx, "injeção de SQL no banco de dados", 3, morto)
	if err != nil {
		t.Fatal(err)
	}
	if len(resultados) == 0 || resultados[0].Via != "lexical" {
		t.Fatalf("resultados = %+v", resultados)
	}
	if resultados[0].ID != "cwe:CWE-89" && resultados[0].ID != "osv:Go:GO-2024-0001" {
		t.Fatalf("topo lexical inesperado: %+v", resultados[0])
	}
	if resultados[0].Score != 1.0 {
		t.Fatalf("score do topo deveria ser normalizado em 1.0: %v", resultados[0].Score)
	}
}

func TestBuscarLexicalSemVetoresECWE(t *testing.T) {
	idx := &indice.Indice{Vetores: map[string]indice.Vetor{}}
	// Sem vetores, nem chama o endpoint (URL morta de propósito).
	morto := modelo.Config{URL: "http://127.0.0.1:1", Timeout: time.Second}

	resultados, err := Buscar(idx, "script injetado no navegador da vítima xss", 3, morto)
	if err != nil {
		t.Fatal(err)
	}
	if len(resultados) == 0 || resultados[0].ID != "cwe:CWE-79" || resultados[0].Via != "lexical" {
		t.Fatalf("XSS: %+v", resultados)
	}

	resultados, err = Buscar(idx, "trocar o id na url e ver o registro de outra pessoa", 3, morto)
	if err != nil {
		t.Fatal(err)
	}
	achou := false
	for _, r := range resultados {
		if r.ID == "cwe:CWE-639" {
			achou = true
		}
	}
	if !achou {
		t.Fatalf("IDOR não apareceu no top-3: %+v", resultados)
	}
}
