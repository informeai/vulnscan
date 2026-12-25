package coletor

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/informeai/vulnscan/internal/indice"
)

// cveFixture monta um item vulnerabilities[] do NVD 2.0.
func cveFixture(id, descricao string, score float64) string {
	return fmt.Sprintf(`{"cve":{"id":%q,"published":"2026-12-01T00:00:00.000","lastModified":"2026-12-20T10:00:00.000",
	 "descriptions":[{"lang":"es","value":"descripcion"},{"lang":"en","value":%q}],
	 "metrics":{"cvssMetricV31":[
	   {"source":"terceiro","type":"Secondary","cvssData":{"version":"3.1","baseScore":1.0,"baseSeverity":"LOW"}},
	   {"source":"nvd@nist.gov","type":"Primary","cvssData":{"version":"3.1","baseScore":%v,"baseSeverity":"CRITICAL"}}],
	  "cvssMetricV2":[{"source":"nvd@nist.gov","type":"Primary","baseSeverity":"HIGH","cvssData":{"version":"2.0","baseScore":7.5}}]},
	 "weaknesses":[{"description":[{"lang":"en","value":"CWE-79"}]},{"description":[{"lang":"en","value":"NVD-CWE-noinfo"},{"lang":"en","value":"CWE-79"},{"lang":"en","value":"CWE-89"}]}],
	 "references":[{"url":"https://exemplo.com/a"},{"url":"https://exemplo.com/a"},{"url":"https://exemplo.com/b"}]}}`,
		id, descricao, score)
}

func paginaNVD(total int, itens ...string) string {
	return fmt.Sprintf(`{"resultsPerPage":2000,"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`,
		total, strings.Join(itens, ","))
}

type registroReq struct {
	query  url.Values
	apiKey string
	temKey bool
}

func TestColetarNVDPaginadoEParse(t *testing.T) {
	var mu sync.Mutex
	var reqs []registroReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, temKey := r.Header["Apikey"]
		mu.Lock()
		reqs = append(reqs, registroReq{r.URL.Query(), r.Header.Get("apiKey"), temKey})
		mu.Unlock()
		switch r.URL.Query().Get("startIndex") {
		case "0":
			fmt.Fprint(w, paginaNVD(3,
				cveFixture("CVE-2026-0001", "Falha um", 9.8),
				cveFixture("CVE-2026-0002", "Falha dois", 5.0)))
		case "2":
			fmt.Fprint(w, paginaNVD(3, cveFixture("CVE-2026-0003", "Falha três", 7.0)))
		default:
			t.Errorf("startIndex inesperado: %s", r.URL.Query().Get("startIndex"))
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	idx, err := indice.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	agora := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c := Novo()
	diff, nota, err := c.ColetarNVD(idx, OpcoesNVD{
		BaseURL: srv.URL, Pausa: -1,
		Agora: func() time.Time { return agora },
	})
	if err != nil {
		t.Fatal(err)
	}
	if diff.Novos != 3 || diff.Atualizados != 0 || diff.Inalterados != 0 {
		t.Fatalf("diff errado: %+v", diff)
	}
	if len(reqs) != 2 {
		t.Fatalf("esperava 2 páginas, veio %d requisições", len(reqs))
	}
	// Primeira coleta: janela dos últimos 30 dias, sem chave no header.
	q := reqs[0].query
	if q.Get("lastModStartDate") != "2026-11-25T12:00:00.000" ||
		q.Get("lastModEndDate") != "2026-12-25T12:00:00.000" ||
		q.Get("resultsPerPage") != "2000" {
		t.Errorf("query da primeira coleta errada: %v", q)
	}
	if reqs[0].temKey {
		t.Error("header apiKey enviado sem chave configurada")
	}
	if !strings.Contains(nota, "primeira coleta") || !strings.Contains(nota, "sem chave") {
		t.Errorf("nota deveria explicar janela inicial e falta de chave: %q", nota)
	}

	ficha := idx.NVD["CVE-2026-0001"]
	if ficha.Descricao != "Falha um" || ficha.CVSS != 9.8 || ficha.CVSSVersao != "3.1" ||
		ficha.Severidade != "CRITICAL" || ficha.Hash == "" {
		t.Errorf("parse CVSS/descrição errado (Primary v3.1 deveria vencer): %+v", ficha)
	}
	if strings.Join(ficha.CWEs, ",") != "CWE-79,CWE-89" {
		t.Errorf("CWEs errados (dedup + descartar NVD-CWE-noinfo): %v", ficha.CWEs)
	}
	if len(ficha.Referencias) != 2 {
		t.Errorf("referências deveriam deduplicar: %v", ficha.Referencias)
	}
	if ficha.Publicado == "" || ficha.Modificado == "" {
		t.Errorf("datas não parseadas: %+v", ficha)
	}

	meta := idx.Fonte("nvd")
	if meta.Data != agora.Format(time.RFC3339) || meta.Contagem != 3 || meta.UltimoDiff.Novos != 3 {
		t.Errorf("meta nvd errado: %+v", meta)
	}
	if len(idx.Mudancas) != 3 || idx.Mudancas[0].Fonte != "nvd" || idx.Mudancas[0].Tipo != "novo" {
		t.Errorf("mudanças erradas: %+v", idx.Mudancas)
	}
	// Salvou: reabrir mantém fichas e meta.
	idx2, err := indice.Abrir(idx.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx2.NVD) != 3 || idx2.Fonte("nvd").Data != meta.Data {
		t.Errorf("índice reaberto incompleto: nvd=%d meta=%+v", len(idx2.NVD), idx2.Fonte("nvd"))
	}
}

func TestColetarNVDIncrementalEAtualizado(t *testing.T) {
	var mu sync.Mutex
	var inicios []string
	descricao := "versão um"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		inicios = append(inicios, r.URL.Query().Get("lastModStartDate"))
		d := descricao
		mu.Unlock()
		fmt.Fprint(w, paginaNVD(1, cveFixture("CVE-2026-0001", d, 9.8)))
	}))
	defer srv.Close()

	idx, _ := indice.Abrir(t.TempDir())
	agora := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	c := Novo()
	op := OpcoesNVD{BaseURL: srv.URL, Pausa: -1, Agora: func() time.Time { return agora }}

	if _, _, err := c.ColetarNVD(idx, op); err != nil {
		t.Fatal(err)
	}
	// Segunda coleta 2 dias depois, mesmo registro: janela a partir do
	// fim anterior e diff inalterado.
	agora = agora.Add(48 * time.Hour)
	idx.Mudancas = nil
	diff, _, err := c.ColetarNVD(idx, op)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Inalterados != 1 || diff.Novos != 0 || len(idx.Mudancas) != 0 {
		t.Errorf("segunda coleta deveria ser inalterada: diff=%+v mudancas=%v", diff, idx.Mudancas)
	}
	// Terceira: descrição mudou no NVD -> atualizado.
	mu.Lock()
	descricao = "versão dois"
	mu.Unlock()
	agora = agora.Add(24 * time.Hour)
	diff, _, err = c.ColetarNVD(idx, op)
	if err != nil {
		t.Fatal(err)
	}
	if diff.Atualizados != 1 || len(idx.Mudancas) != 1 || idx.Mudancas[0].Tipo != "atualizado" {
		t.Errorf("terceira coleta deveria atualizar: diff=%+v mudancas=%v", diff, idx.Mudancas)
	}
	mu.Lock()
	defer mu.Unlock()
	esperado := []string{"2026-11-25T12:00:00.000", "2026-12-25T12:00:00.000", "2026-12-27T12:00:00.000"}
	if strings.Join(inicios, " ") != strings.Join(esperado, " ") {
		t.Errorf("inícios de janela errados:\n veio %v\n quer %v", inicios, esperado)
	}
}

func TestColetarNVDJanelasDe120Dias(t *testing.T) {
	var mu sync.Mutex
	var janelas [][2]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		janelas = append(janelas, [2]string{
			r.URL.Query().Get("lastModStartDate"), r.URL.Query().Get("lastModEndDate")})
		mu.Unlock()
		fmt.Fprint(w, paginaNVD(0))
	}))
	defer srv.Close()

	idx, _ := indice.Abrir(t.TempDir())
	agora := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	idx.Fonte("nvd").Data = agora.Add(-200 * 24 * time.Hour).Format(time.RFC3339)
	_, _, err := Novo().ColetarNVD(idx, OpcoesNVD{
		BaseURL: srv.URL, Pausa: -1, Agora: func() time.Time { return agora },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(janelas) != 2 {
		t.Fatalf("200 dias deveriam virar 2 janelas, veio %v", janelas)
	}
	if janelas[0][1] != janelas[1][0] || janelas[1][1] != "2026-12-25T00:00:00.000" {
		t.Errorf("janelas não contíguas até agora: %v", janelas)
	}
	for _, j := range janelas {
		inicio, _ := time.Parse("2006-01-02T15:04:05.000", j[0])
		fim, _ := time.Parse("2006-01-02T15:04:05.000", j[1])
		if fim.Sub(inicio) > 120*24*time.Hour {
			t.Errorf("janela maior que 120 dias: %v", j)
		}
	}
}

func TestColetarNVDBackoff429(t *testing.T) {
	tentativas := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tentativas++
		if tentativas == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, "rate limit")
			return
		}
		fmt.Fprint(w, paginaNVD(1, cveFixture("CVE-2026-0001", "Falha", 9.8)))
	}))
	defer srv.Close()

	idx, _ := indice.Abrir(t.TempDir())
	var esperas []time.Duration
	diff, _, err := Novo().ColetarNVD(idx, OpcoesNVD{
		BaseURL: srv.URL, Pausa: time.Millisecond,
		Dormir: func(d time.Duration) { esperas = append(esperas, d) },
	})
	if err != nil {
		t.Fatal(err)
	}
	if diff.Novos != 1 || tentativas != 2 {
		t.Fatalf("429 uma vez depois sucesso: diff=%+v tentativas=%d", diff, tentativas)
	}
	// Retry-After de 2s respeitado (via Dormir falso, sem esperar de verdade).
	achou := false
	for _, e := range esperas {
		if e == 2*time.Second {
			achou = true
		}
	}
	if !achou {
		t.Errorf("Retry-After não respeitado; esperas=%v", esperas)
	}
}

func TestColetarNVD429PersistenteNaoAvancaMeta(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		fmt.Fprint(w, "Forbidden")
	}))
	defer srv.Close()

	idx, _ := indice.Abrir(t.TempDir())
	antes := "2026-12-01T00:00:00Z"
	idx.Fonte("nvd").Data = antes
	_, _, err := Novo().ColetarNVD(idx, OpcoesNVD{
		BaseURL: srv.URL, Pausa: -1, MaxTentativas: 2,
		Agora: func() time.Time { return time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC) },
	})
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("esperava erro honesto de 403, veio %v", err)
	}
	if idx.Fonte("nvd").Data != antes {
		t.Errorf("meta avançou apesar do erro: %q", idx.Fonte("nvd").Data)
	}
}

func TestColetarNVDChaveNoHeaderENaoGravada(t *testing.T) {
	const chave = "chave-secreta-de-teste"
	var recebida string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		recebida = r.Header.Get("apiKey")
		fmt.Fprint(w, paginaNVD(1, cveFixture("CVE-2026-0001", "Falha", 9.8)))
	}))
	defer srv.Close()

	idx, _ := indice.Abrir(t.TempDir())
	_, nota, err := Novo().ColetarNVD(idx, OpcoesNVD{
		BaseURL: srv.URL, Chave: chave, Pausa: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if recebida != chave {
		t.Errorf("chave não enviada no header apiKey: %q", recebida)
	}
	if strings.Contains(nota, chave) {
		t.Error("chave vazou na nota")
	}
	for _, nome := range []string{"meta.json", "mudancas.json", "kev.json"} {
		dados, err := os.ReadFile(filepath.Join(idx.Dir, nome))
		if err == nil && strings.Contains(string(dados), chave) {
			t.Errorf("chave gravada em %s", nome)
		}
	}
	dados, _ := os.ReadFile(filepath.Join(idx.Dir, "nvd.gob"))
	if strings.Contains(string(dados), chave) {
		t.Error("chave gravada em nvd.gob")
	}
}

func TestFichaEnriquecida(t *testing.T) {
	idx, _ := indice.Abrir(t.TempDir())
	refs := make([]string, 12)
	for i := range refs {
		refs[i] = fmt.Sprintf("https://exemplo.com/%d", i)
	}
	idx.NVD["CVE-2026-0001"] = indice.FichaCVE{
		ID: "CVE-2026-0001", Descricao: "Falha grave", CVSS: 9.8,
		CVSSVersao: "3.1", Severidade: "CRITICAL", CWEs: []string{"CWE-79"},
		Referencias: refs, Publicado: "2026-12-01T00:00:00.000",
		Modificado: "2026-12-20T10:00:00.000",
	}
	idx.KEV["CVE-2026-0001"] = indice.EntradaKEV{
		CVE: "CVE-2026-0001", DataAdicion: "2026-12-10", Prazo: "2026-12-31",
		Ransomware: "Known",
	}
	idx.EPSS["CVE-2026-0001"] = indice.ScoreEPSS{EPSS: 0.87, Percentile: 0.99}
	idx.KEV["CVE-2026-0002"] = indice.EntradaKEV{CVE: "CVE-2026-0002", Prazo: "2027-01-15"}

	texto, ok := FichaEnriquecida(idx, "cve-2026-0001")
	if !ok {
		t.Fatalf("ficha presente deveria dar ok=true:\n%s", texto)
	}
	for _, trecho := range []string{
		"CVE-2026-0001", "Falha grave", "CVSS 9.8 (v3.1)", "crítica",
		"CWE-79", "KEV: sim", "prazo de correção 2026-12-31", "ransomware",
		"EPSS: 0.8700", "e mais 2",
	} {
		if !strings.Contains(texto, trecho) {
			t.Errorf("ficha sem %q:\n%s", trecho, texto)
		}
	}

	// Sem ficha NVD, mas com KEV: ok=false, mostra o que há + orientação.
	texto, ok = FichaEnriquecida(idx, "CVE-2026-0002")
	if ok || !strings.Contains(texto, "KEV: sim") || !strings.Contains(texto, "coletar --nvd") {
		t.Errorf("ficha parcial errada: ok=%v\n%s", ok, texto)
	}
	// Totalmente ausente.
	texto, ok = FichaEnriquecida(idx, "CVE-2026-9999")
	if ok || !strings.Contains(texto, "coletar --nvd") {
		t.Errorf("ausente deveria orientar a coletar: ok=%v\n%s", ok, texto)
	}
}
