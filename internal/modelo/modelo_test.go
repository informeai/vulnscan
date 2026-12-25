package modelo

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func lerCorpo(t *testing.T, r *http.Request) map[string]any {
	t.Helper()
	dados, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	var corpo map[string]any
	if err := json.Unmarshal(dados, &corpo); err != nil {
		t.Fatalf("corpo não é JSON: %v (%s)", err, dados)
	}
	return corpo
}

func TestConversarOllama(t *testing.T) {
	var caminho string
	var corpo map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caminho = r.URL.Path
		corpo = lerCorpo(t, r)
		json.NewEncoder(w).Encode(map[string]any{
			"message": map[string]any{"role": "assistant", "content": "resposta ollama"},
			"done":    true,
		})
	}))
	defer srv.Close()

	texto, err := Config{URL: srv.URL}.Conversar("seja breve", "oi")
	if err != nil {
		t.Fatal(err)
	}
	if texto != "resposta ollama" {
		t.Fatalf("texto = %q", texto)
	}
	if caminho != "/api/chat" {
		t.Fatalf("caminho = %q, esperado /api/chat", caminho)
	}
	if corpo["model"] != ModeloPadrao {
		t.Fatalf("model = %v, esperado padrão %q", corpo["model"], ModeloPadrao)
	}
	if corpo["stream"] != false {
		t.Fatalf("stream = %v, esperado false", corpo["stream"])
	}
	msgs, _ := corpo["messages"].([]any)
	if len(msgs) != 2 {
		t.Fatalf("messages = %v", corpo["messages"])
	}
}

func TestConversarOpenAI(t *testing.T) {
	var caminho string
	var corpo map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caminho = r.URL.Path
		corpo = lerCorpo(t, r)
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{"role": "assistant", "content": "resposta openai"},
			}},
		})
	}))
	defer srv.Close()

	texto, err := Config{URL: srv.URL + "/v1", Modelo: "modelo-x"}.Conversar("", "oi")
	if err != nil {
		t.Fatal(err)
	}
	if texto != "resposta openai" {
		t.Fatalf("texto = %q", texto)
	}
	if caminho != "/v1/chat/completions" {
		t.Fatalf("caminho = %q, esperado /v1/chat/completions", caminho)
	}
	if corpo["model"] != "modelo-x" {
		t.Fatalf("model = %v", corpo["model"])
	}
}

func TestErroAcionavelConexaoRecusada(t *testing.T) {
	_, err := Config{URL: "http://127.0.0.1:1", Timeout: 2 * time.Second}.Conversar("", "oi")
	if err == nil {
		t.Fatal("esperava erro")
	}
	for _, trecho := range []string{
		"ollama pull qwen2.5-coder:3b", "ollama serve", "--modelo-url", "--modelo",
	} {
		if !strings.Contains(err.Error(), trecho) {
			t.Fatalf("erro sem %q: %v", trecho, err)
		}
	}
}

func TestErroAcionavel404Modelo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		json.NewEncoder(w).Encode(map[string]any{"error": "model 'x' not found"})
	}))
	defer srv.Close()

	_, err := Config{URL: srv.URL, Modelo: "x"}.Conversar("", "oi")
	if err == nil || !strings.Contains(err.Error(), "ollama pull x") {
		t.Fatalf("erro = %v", err)
	}
}

func TestEmbedOllama(t *testing.T) {
	chamadas := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/embeddings" {
			t.Errorf("caminho = %q", r.URL.Path)
		}
		corpo := lerCorpo(t, r)
		if corpo["model"] != ModeloEmbeddingPadrao {
			t.Errorf("model = %v", corpo["model"])
		}
		chamadas++
		json.NewEncoder(w).Encode(map[string]any{"embedding": []float32{float32(chamadas), 0.5}})
	}))
	defer srv.Close()

	vetores, err := Config{URL: srv.URL}.Embed([]string{"um", "dois"})
	if err != nil {
		t.Fatal(err)
	}
	if chamadas != 2 {
		t.Fatalf("chamadas = %d, esperado 1 por texto", chamadas)
	}
	if len(vetores) != 2 || vetores[0][0] != 1 || vetores[1][0] != 2 {
		t.Fatalf("vetores = %v", vetores)
	}
}

func TestEmbedOpenAI(t *testing.T) {
	chamadas := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/embeddings" {
			t.Errorf("caminho = %q", r.URL.Path)
		}
		corpo := lerCorpo(t, r)
		entrada, _ := corpo["input"].([]any)
		if len(entrada) != 2 {
			t.Errorf("input = %v", corpo["input"])
		}
		chamadas++
		// Fora de ordem de propósito: o cliente ordena pelo index.
		json.NewEncoder(w).Encode(map[string]any{"data": []any{
			map[string]any{"index": 1, "embedding": []float32{2, 0}},
			map[string]any{"index": 0, "embedding": []float32{1, 0}},
		}})
	}))
	defer srv.Close()

	cfg := Config{URL: srv.URL + "/v1", ModeloEmbedding: "emb-x"}
	vetores, err := cfg.Embed([]string{"um", "dois"})
	if err != nil {
		t.Fatal(err)
	}
	if chamadas != 1 {
		t.Fatalf("chamadas = %d, esperado 1 em lote", chamadas)
	}
	if vetores[0][0] != 1 || vetores[1][0] != 2 {
		t.Fatalf("vetores fora de ordem: %v", vetores)
	}
}

func TestPadroes(t *testing.T) {
	var c Config
	if c.URLBase() != "http://localhost:11434" || c.ModeloEfetivo() != "qwen2.5-coder:3b" ||
		c.ModeloEmbeddingEfetivo() != "multilingual-e5-small" {
		t.Fatalf("padrões: %q %q %q", c.URLBase(), c.ModeloEfetivo(), c.ModeloEmbeddingEfetivo())
	}
	if (Config{URL: "http://localhost:11434/"}).openAI() {
		t.Fatal("11434 não é OpenAI")
	}
	if !(Config{URL: "http://localhost:8080/v1"}).openAI() {
		t.Fatal("/v1 é OpenAI")
	}
}
