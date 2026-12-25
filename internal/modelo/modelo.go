// Package modelo é o cliente do modelo local (Ollama ou servidor
// compatível com a API da OpenAI, ex.: llama.cpp, LM Studio, vLLM).
//
// Nada aqui chama rede externa por conta própria: o endpoint é o que o
// usuário configurar (padrão: Ollama em http://localhost:11434). Se o
// servidor não estiver de pé ou o modelo não existir, o erro diz como
// subir — este pacote nunca inventa uma resposta.
package modelo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

// Padrões usados quando os campos de Config vêm vazios.
const (
	URLPadrao             = "http://localhost:11434"
	ModeloPadrao          = "qwen2.5-coder:3b"
	ModeloEmbeddingPadrao = "multilingual-e5-small"
	timeoutPadrao         = 120 * time.Second
	trechoCorpoErroMaximo = 300
)

// Config aponta para o servidor de modelo local.
//
// URL vazia usa URLPadrao (Ollama). Uma URL contendo "/v1" é tratada
// como API compatível com OpenAI (POST {URL}/chat/completions e
// {URL}/embeddings); qualquer outra (inclusive a porta 11434 do Ollama
// ou uma URL sem caminho) é tratada como Ollama (POST {URL}/api/chat e
// {URL}/api/embeddings).
//
// ModeloEmbedding é o modelo usado só para embeddings, separado do
// modelo de conversa. O padrão é "multilingual-e5-small"; atenção: esse
// nome pode não existir no seu servidor — no Ollama é preciso um modelo
// de embedding equivalente que esteja de fato disponível/baixado lá
// (confira com `ollama list`), e o nome exato vai em --modelo-embedding
// ou no campo ModeloEmbedding. Este pacote não presume disponibilidade.
type Config struct {
	URL             string
	Modelo          string
	ModeloEmbedding string
	Cliente         *http.Client
	Timeout         time.Duration
}

// URLBase devolve a URL efetiva, sem barra final.
func (c Config) URLBase() string {
	u := strings.TrimSpace(c.URL)
	if u == "" {
		u = URLPadrao
	}
	return strings.TrimRight(u, "/")
}

// ModeloEfetivo devolve o modelo de conversa efetivo.
func (c Config) ModeloEfetivo() string {
	if strings.TrimSpace(c.Modelo) != "" {
		return c.Modelo
	}
	return ModeloPadrao
}

// ModeloEmbeddingEfetivo devolve o modelo de embedding efetivo.
func (c Config) ModeloEmbeddingEfetivo() string {
	if strings.TrimSpace(c.ModeloEmbedding) != "" {
		return c.ModeloEmbedding
	}
	return ModeloEmbeddingPadrao
}

// openAI diz se a URL aponta para uma API compatível com OpenAI.
func (c Config) openAI() bool {
	return strings.Contains(c.URLBase(), "/v1")
}

func (c Config) cliente() *http.Client {
	if c.Cliente != nil {
		return c.Cliente
	}
	return &http.Client{}
}

func (c Config) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return timeoutPadrao
}

// erroAcionavel monta a mensagem em pt-BR para servidor fora do ar,
// timeout ou modelo inexistente (404), dizendo como subir o Ollama e
// quais flags ajustar. modelo é o modelo que faltou (conversa ou
// embedding).
func (c Config) erroAcionavel(modelo string, causa error) error {
	return fmt.Errorf("modelo local indisponível em %s (modelo %q): %v\n"+
		"para subir com Ollama: ollama pull %s && ollama serve\n"+
		"ou aponte para outro servidor/modelo com as flags --modelo-url e --modelo "+
		"(para embeddings, ajuste também o modelo de embedding)",
		c.URLBase(), modelo, causa, modelo)
}

// post envia JSON e devolve o corpo da resposta 2xx. Erros de conexão,
// timeout e 404 viram erro acionável; outros status trazem o trecho do
// corpo para diagnóstico.
func (c Config) post(caminho string, corpo any, modelo string) ([]byte, error) {
	dados, err := json.Marshal(corpo)
	if err != nil {
		return nil, err
	}
	ctx, cancelar := context.WithTimeout(context.Background(), c.timeout())
	defer cancelar()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.URLBase()+caminho, bytes.NewReader(dados))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.cliente().Do(req)
	if err != nil {
		if ehConexaoOuTimeout(err) {
			return nil, c.erroAcionavel(modelo, err)
		}
		return nil, fmt.Errorf("chamar modelo local em %s: %w", c.URLBase(), err)
	}
	defer resp.Body.Close()
	resposta, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, fmt.Errorf("ler resposta do modelo local: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, c.erroAcionavel(modelo,
			fmt.Errorf("servidor respondeu 404 (modelo não encontrado?): %s", trecho(resposta)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("modelo local em %s respondeu %s: %s",
			c.URLBase(), resp.Status, trecho(resposta))
	}
	return resposta, nil
}

func ehConexaoOuTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var erroRede net.Error
	if errors.As(err, &erroRede) {
		return true // conexão recusada, timeout de rede, DNS etc.
	}
	// http.Client embrulha os erros acima em *url.Error; a checagem por
	// texto cobre casos em que a cadeia não expõe net.Error.
	msg := err.Error()
	return strings.Contains(msg, "connection refused") ||
		strings.Contains(msg, "Client.Timeout") ||
		strings.Contains(msg, "context deadline exceeded")
}

func trecho(corpo []byte) string {
	s := strings.TrimSpace(string(corpo))
	if len(s) > trechoCorpoErroMaximo {
		s = s[:trechoCorpoErroMaximo] + "…"
	}
	if s == "" {
		return "(sem corpo)"
	}
	return s
}

type mensagem struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// Conversar envia system+user ao modelo de conversa e devolve o texto
// da resposta. system vazio é omitido.
func (c Config) Conversar(system, user string) (string, error) {
	mensagens := []mensagem{}
	if strings.TrimSpace(system) != "" {
		mensagens = append(mensagens, mensagem{Role: "system", Content: system})
	}
	mensagens = append(mensagens, mensagem{Role: "user", Content: user})
	modelo := c.ModeloEfetivo()

	if c.openAI() {
		corpo, err := c.post("/chat/completions", map[string]any{
			"model":    modelo,
			"messages": mensagens,
			"stream":   false,
		}, modelo)
		if err != nil {
			return "", err
		}
		var resp struct {
			Choices []struct {
				Message mensagem `json:"message"`
			} `json:"choices"`
		}
		if err := json.Unmarshal(corpo, &resp); err != nil {
			return "", fmt.Errorf("resposta do modelo local ilegível: %w", err)
		}
		if len(resp.Choices) == 0 || strings.TrimSpace(resp.Choices[0].Message.Content) == "" {
			return "", fmt.Errorf("modelo local em %s devolveu resposta vazia", c.URLBase())
		}
		return resp.Choices[0].Message.Content, nil
	}

	corpo, err := c.post("/api/chat", map[string]any{
		"model":    modelo,
		"messages": mensagens,
		"stream":   false,
	}, modelo)
	if err != nil {
		return "", err
	}
	var resp struct {
		Message  mensagem `json:"message"`
		Response string   `json:"response"` // /api/generate, por tolerância
	}
	if err := json.Unmarshal(corpo, &resp); err != nil {
		return "", fmt.Errorf("resposta do modelo local ilegível: %w", err)
	}
	texto := resp.Message.Content
	if strings.TrimSpace(texto) == "" {
		texto = resp.Response
	}
	if strings.TrimSpace(texto) == "" {
		return "", fmt.Errorf("modelo local em %s devolveu resposta vazia", c.URLBase())
	}
	return texto, nil
}

// Embed vetoriza os textos com o modelo de embedding, na mesma ordem.
// No Ollama é uma chamada por texto (POST /api/embeddings); na API
// compatível com OpenAI vai tudo num POST /v1/embeddings só — quem
// chama com muitos textos deve fatiar (internal/busca faz isso).
func (c Config) Embed(textos []string) ([][]float32, error) {
	if len(textos) == 0 {
		return nil, nil
	}
	modelo := c.ModeloEmbeddingEfetivo()

	if c.openAI() {
		corpo, err := c.post("/embeddings", map[string]any{
			"model": modelo,
			"input": textos,
		}, modelo)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Data []struct {
				Index     int       `json:"index"`
				Embedding []float32 `json:"embedding"`
			} `json:"data"`
		}
		if err := json.Unmarshal(corpo, &resp); err != nil {
			return nil, fmt.Errorf("resposta de embeddings ilegível: %w", err)
		}
		if len(resp.Data) != len(textos) {
			return nil, fmt.Errorf("modelo de embedding devolveu %d vetores para %d textos",
				len(resp.Data), len(textos))
		}
		sort.Slice(resp.Data, func(i, j int) bool { return resp.Data[i].Index < resp.Data[j].Index })
		vetores := make([][]float32, len(resp.Data))
		for i, d := range resp.Data {
			if len(d.Embedding) == 0 {
				return nil, fmt.Errorf("modelo de embedding devolveu vetor vazio (texto %d)", i)
			}
			vetores[i] = d.Embedding
		}
		return vetores, nil
	}

	vetores := make([][]float32, 0, len(textos))
	for _, texto := range textos {
		corpo, err := c.post("/api/embeddings", map[string]any{
			"model":  modelo,
			"prompt": texto,
		}, modelo)
		if err != nil {
			return nil, err
		}
		var resp struct {
			Embedding  []float32   `json:"embedding"`
			Embeddings [][]float32 `json:"embeddings"` // formato novo, por tolerância
		}
		if err := json.Unmarshal(corpo, &resp); err != nil {
			return nil, fmt.Errorf("resposta de embeddings ilegível: %w", err)
		}
		vetor := resp.Embedding
		if len(vetor) == 0 && len(resp.Embeddings) > 0 {
			vetor = resp.Embeddings[0]
		}
		if len(vetor) == 0 {
			return nil, fmt.Errorf("modelo de embedding devolveu vetor vazio")
		}
		vetores = append(vetores, vetor)
	}
	return vetores, nil
}
