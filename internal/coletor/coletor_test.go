package coletor

import (
	"archive/zip"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/informeai/vulnscan/internal/indice"
)

const kevV1 = `{"catalogVersion":"2026.12.23","dateReleased":"2026-12-23T00:00:00Z","vulnerabilities":[
 {"cveID":"CVE-2026-0001","vendorProject":"ACME","product":"X","vulnerabilityName":"Falha X","dateAdded":"2026-12-20"},
 {"cveID":"CVE-2026-0002","vendorProject":"ACME","product":"Y","vulnerabilityName":"Falha Y","dateAdded":"2026-12-21"}]}`

const kevV2 = `{"catalogVersion":"2026.12.24","dateReleased":"2026-12-24T00:00:00Z","vulnerabilities":[
 {"cveID":"CVE-2026-0001","vendorProject":"ACME","product":"X","vulnerabilityName":"Falha X revisada","dateAdded":"2026-12-20"},
 {"cveID":"CVE-2026-0003","vendorProject":"ACME","product":"Z","vulnerabilityName":"Falha Z","dateAdded":"2026-12-24"}]}`

const epssV1 = "#model_version:v1,score_date:2026-12-25T00:00:00Z\ncve,epss,percentile\nCVE-2026-0001,0.87,0.99\nCVE-2026-0002,0.02,0.50\n"

const osvRegistro = `{"id":"GO-2026-0001","aliases":["CVE-2026-0001","GHSA-aaaa"],"summary":"Falha no pacote exemplo","modified":"2026-12-20T00:00:00Z","affected":[{"package":{"name":"exemplo.com/pacote","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.2.5"}]}]}]}`

func zipCom(t *testing.T, arquivos map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for nome, conteudo := range arquivos {
		w, _ := zw.Create(nome)
		fmt.Fprint(w, conteudo)
	}
	zw.Close()
	return buf.Bytes()
}

// servidorFixture simula as três fontes com ETag e estado mutável.
type fixture struct {
	kev      atomic.Value // string
	kevETag  atomic.Value
	osvCSV   atomic.Value
	osvETag  atomic.Value
	baixados atomic.Int32 // registros OSV individuais baixados
}

func (f *fixture) servidor(t *testing.T) *httptest.Server {
	zipOSV := zipCom(t, map[string]string{"GO-2026-0001.json": osvRegistro})
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		etag := f.kevETag.Load().(string)
		if r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		fmt.Fprint(w, f.kev.Load().(string))
	})
	mux.HandleFunc("/epss.csv", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"epss1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"epss1"`)
		fmt.Fprint(w, epssV1)
	})
	mux.HandleFunc("/Go/all.zip", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"zip1"`)
		w.Write(zipOSV)
	})
	mux.HandleFunc("/Go/modified_id.csv", func(w http.ResponseWriter, r *http.Request) {
		etag := f.osvETag.Load().(string)
		if r.Header.Get("If-None-Match") == etag && etag != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", etag)
		fmt.Fprint(w, f.osvCSV.Load().(string))
	})
	mux.HandleFunc("/Go/", func(w http.ResponseWriter, r *http.Request) {
		f.baixados.Add(1)
		fmt.Fprint(w, strings.Replace(osvRegistro, "2026-12-20", "2026-12-24", 1))
	})
	return httptest.NewServer(mux)
}

func TestColetaIncremental(t *testing.T) {
	f := &fixture{}
	f.kev.Store(kevV1)
	f.kevETag.Store(`"kev1"`)
	f.osvCSV.Store("2026-12-20T00:00:00Z,GO-2026-0001\n")
	f.osvETag.Store(`"csv1"`)
	srv := f.servidor(t)
	defer srv.Close()

	idx, err := indice.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	c := Novo()
	c.URLKEV = srv.URL + "/kev.json"
	c.URLEPSS = srv.URL + "/epss.csv"
	c.BaseOSV = srv.URL

	// Primeira coleta: tudo novo.
	rel, err := c.Coletar(idx, []string{"Go"})
	if err != nil {
		t.Fatal(err)
	}
	if rel.Fontes["kev"].Novos != 2 || rel.Fontes["epss"].Novos != 2 || rel.Fontes["osv-Go"].Novos != 1 {
		t.Fatalf("primeira coleta deveria ser tudo novo: %+v", rel.Fontes)
	}

	// Segunda coleta sem mudança: 304 em tudo, zero gravações novas.
	rel, err = c.Coletar(idx, []string{"Go"})
	if err != nil {
		t.Fatal(err)
	}
	for nome, d := range rel.Fontes {
		if d.Novos+d.Atualizados+d.Removidos != 0 {
			t.Errorf("fonte %s mudou sem mudança na origem: %+v", nome, d)
		}
	}
	if f.baixados.Load() != 0 {
		t.Errorf("baixou %d registros OSV sem necessidade", f.baixados.Load())
	}

	// Terceira: KEV com 1 atualizado, 1 novo, 1 removido; OSV modificado.
	f.kev.Store(kevV2)
	f.kevETag.Store(`"kev2"`)
	f.osvCSV.Store("2026-12-24T00:00:00Z,GO-2026-0001\n")
	f.osvETag.Store(`"csv2"`)
	rel, err = c.Coletar(idx, []string{"Go"})
	if err != nil {
		t.Fatal(err)
	}
	if d := rel.Fontes["kev"]; d.Novos != 1 || d.Atualizados != 1 || d.Removidos != 1 {
		t.Errorf("diff KEV errado: %+v", d)
	}
	if d := rel.Fontes["osv-Go"]; d.Atualizados != 1 || d.Novos != 0 {
		t.Errorf("diff OSV errado: %+v", d)
	}
	if f.baixados.Load() != 1 {
		t.Errorf("deveria baixar só o registro OSV que mudou, baixou %d", f.baixados.Load())
	}
	if idx.OSV["Go"]["GO-2026-0001"].Modificado != "2026-12-24T00:00:00Z" {
		t.Error("registro OSV não foi atualizado")
	}

	// Persistência: reabrir o índice mantém tudo.
	idx2, err := indice.Abrir(idx.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(idx2.KEV) != 2 || len(idx2.EPSS) != 2 || len(idx2.OSV["Go"]) != 1 || !idx2.Existe() {
		t.Errorf("índice reaberto incompleto: kev=%d epss=%d osv=%d", len(idx2.KEV), len(idx2.EPSS), len(idx2.OSV["Go"]))
	}
}
