// Package coletor busca as fontes públicas (CISA KEV, EPSS, OSV.dev)
// de forma incremental: ETag/If-Modified-Since, versão/data por fonte,
// hash por registro e, no OSV, o modified_id.csv para baixar só os
// registros que mudaram. Primeira coleta do OSV usa o all.zip do
// ecossistema; as seguintes baixam só o diff.
package coletor

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

// URLs públicas (sem chave), verificadas em 25 dez 2026.
const (
	URLKEV  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	URLEPSS = "https://epss.cyentia.com/epss_scores-current.csv.gz"
	BaseOSV = "https://osv-vulnerabilities.storage.googleapis.com"
)

// Ecossistemas padrão do OSV (coleta leve). React entra via npm:
// react/react-dom são pacotes npm comuns, sem ecossistema próprio.
var EcossistemasPadrao = []string{"Go", "npm", "PyPI"}

// EcossistemasSuportados são os nomes oficiais no storage do OSV
// (verificados em 25 dez 2026: modified_id.csv responde 200 em todos).
// npm e Maven são os maiores; Pub e Hex, os menores.
var EcossistemasSuportados = []string{
	"Go", "npm", "PyPI", // padrão leve
	"Maven",     // Java/Kotlin (pom.xml, gradle.lockfile)
	"NuGet",     // .NET/C# (packages.lock.json, .csproj)
	"crates.io", // Rust (Cargo.lock)
	"RubyGems",  // Ruby (Gemfile.lock)
	"Packagist", // PHP (composer.lock)
	"Pub",       // Dart/Flutter (pubspec.lock)
	"Hex",       // Elixir (mix.lock)
}

// apelidos aceitos na flag, mapeados para o nome oficial do OSV.
var apelidos = map[string]string{
	"go": "Go", "npm": "npm", "node": "npm", "react": "npm",
	"pypi": "PyPI", "python": "PyPI",
	"maven": "Maven", "java": "Maven", "kotlin": "Maven",
	"nuget": "NuGet", "dotnet": "NuGet", ".net": "NuGet", "csharp": "NuGet", "c#": "NuGet",
	"crates.io": "crates.io", "crates": "crates.io", "rust": "crates.io", "cargo": "crates.io",
	"rubygems": "RubyGems", "ruby": "RubyGems", "gem": "RubyGems",
	"packagist": "Packagist", "php": "Packagist", "composer": "Packagist",
	"pub": "Pub", "dart": "Pub", "flutter": "Pub",
	"hex": "Hex", "elixir": "Hex",
}

// ValidarEcossistemas normaliza a lista da flag --ecossistemas:
// aceita nomes oficiais, apelidos por linguagem e "todos".
// Lista vazia devolve o padrão leve.
func ValidarEcossistemas(entrada []string) ([]string, error) {
	if len(entrada) == 0 {
		return EcossistemasPadrao, nil
	}
	vistos := map[string]bool{}
	var saida []string
	for _, item := range entrada {
		nome := strings.TrimSpace(item)
		if nome == "" {
			continue
		}
		if strings.EqualFold(nome, "todos") || strings.EqualFold(nome, "all") {
			return EcossistemasSuportados, nil
		}
		oficial, ok := apelidos[strings.ToLower(nome)]
		if !ok {
			return nil, fmt.Errorf("ecossistema desconhecido: %q (suportados: %s; ou \"todos\")",
				nome, strings.Join(EcossistemasSuportados, ", "))
		}
		if !vistos[oficial] {
			vistos[oficial] = true
			saida = append(saida, oficial)
		}
	}
	if len(saida) == 0 {
		return EcossistemasPadrao, nil
	}
	return saida, nil
}

// Coletor guarda cliente e bases (trocáveis nos testes).
type Coletor struct {
	Cliente *http.Client
	URLKEV  string
	URLEPSS string
	BaseOSV string
	Agora   func() time.Time
}

// Novo cria um coletor com as URLs reais.
func Novo() *Coletor {
	return &Coletor{
		Cliente: &http.Client{Timeout: 10 * time.Minute},
		URLKEV:  URLKEV,
		URLEPSS: URLEPSS,
		BaseOSV: BaseOSV,
		Agora:   time.Now,
	}
}

// Relatorio é o resultado de uma coleta, por fonte.
type Relatorio struct {
	Fontes map[string]indice.Diff
	Notas  []string
}

// Coletar atualiza o índice a partir das fontes, só com o diff.
func (c *Coletor) Coletar(idx *indice.Indice, ecossistemas []string) (*Relatorio, error) {
	rel := &Relatorio{Fontes: map[string]indice.Diff{}}
	idx.Mudancas = nil // diff detalhado desta coleta, para `alertas`
	var err error
	ecossistemas, err = ValidarEcossistemas(ecossistemas)
	if err != nil {
		return rel, err
	}
	if diff, nota, err := c.coletarKEV(idx); err != nil {
		return rel, fmt.Errorf("KEV: %w", err)
	} else {
		rel.Fontes["kev"] = diff
		if nota != "" {
			rel.Notas = append(rel.Notas, nota)
		}
	}
	if diff, nota, err := c.coletarEPSS(idx); err != nil {
		return rel, fmt.Errorf("EPSS: %w", err)
	} else {
		rel.Fontes["epss"] = diff
		if nota != "" {
			rel.Notas = append(rel.Notas, nota)
		}
	}
	for _, eco := range ecossistemas {
		diff, nota, err := c.coletarOSV(idx, eco)
		if err != nil {
			return rel, fmt.Errorf("OSV %s: %w", eco, err)
		}
		rel.Fontes["osv-"+eco] = diff
		if nota != "" {
			rel.Notas = append(rel.Notas, nota)
		}
	}
	idx.Meta.UltimaColeta = c.Agora()
	if err := idx.Salvar(); err != nil {
		return rel, err
	}
	return rel, nil
}

// buscar faz GET condicional; devolve (corpo, naoMudou, etag, lastModified, err).
func (c *Coletor) buscar(url string, meta *indice.FonteMeta) ([]byte, bool, string, string, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, false, "", "", err
	}
	req.Header.Set("User-Agent", "vulnscan/0.1 (+https://github.com/informeai/vulnscan)")
	if meta != nil && meta.ETag != "" {
		req.Header.Set("If-None-Match", meta.ETag)
	}
	if meta != nil && meta.LastModified != "" {
		req.Header.Set("If-Modified-Since", meta.LastModified)
	}
	resp, err := c.Cliente.Do(req)
	if err != nil {
		return nil, false, "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return nil, true, meta.ETag, meta.LastModified, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, "", "", fmt.Errorf("HTTP %d em %s", resp.StatusCode, url)
	}
	corpo, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, false, "", "", err
	}
	return corpo, false, resp.Header.Get("ETag"), resp.Header.Get("Last-Modified"), nil
}

func (c *Coletor) coletarKEV(idx *indice.Indice) (indice.Diff, string, error) {
	meta := idx.Fonte("kev")
	corpo, naoMudou, etag, lastMod, err := c.buscar(c.URLKEV, meta)
	if err != nil {
		return indice.Diff{}, "", err
	}
	agora := c.Agora()
	if naoMudou {
		meta.UltimaColeta = agora
		meta.UltimoDiff = indice.Diff{Inalterados: len(idx.KEV)}
		return meta.UltimoDiff, "KEV sem mudança (304)", nil
	}
	var catalogo struct {
		CatalogVersion string              `json:"catalogVersion"`
		DateReleased   string              `json:"dateReleased"`
		Vulns          []indice.EntradaKEV `json:"vulnerabilities"`
		Brutos         []json.RawMessage   `json:"-"`
	}
	// Segunda passada para hash por registro bruto.
	var bruto struct {
		Vulns []json.RawMessage `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(corpo, &catalogo); err != nil {
		return indice.Diff{}, "", err
	}
	_ = json.Unmarshal(corpo, &bruto)
	novo := map[string]indice.EntradaKEV{}
	var diff indice.Diff
	for i, e := range catalogo.Vulns {
		if i < len(bruto.Vulns) {
			// Hash sobre a forma enxuta gravada, para comparar com o índice.
			enxuto, _ := json.Marshal(e)
			e.Hash = indice.HashRegistro(enxuto)
			_ = bruto.Vulns[i]
		}
		novo[e.CVE] = e
		if antigo, ok := idx.KEV[e.CVE]; !ok {
			diff.Novos++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "kev", ID: e.CVE, Tipo: "novo", Quando: agora})
		} else if antigo.Hash != e.Hash {
			diff.Atualizados++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "kev", ID: e.CVE, Tipo: "atualizado", Quando: agora})
		} else {
			diff.Inalterados++
		}
	}
	for cve := range idx.KEV {
		if _, ok := novo[cve]; !ok {
			diff.Removidos++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "kev", ID: cve, Tipo: "removido", Quando: agora})
		}
	}
	idx.KEV = novo
	meta.ETag, meta.LastModified = etag, lastMod
	meta.Versao, meta.Data = catalogo.CatalogVersion, catalogo.DateReleased
	meta.Contagem = len(novo)
	meta.UltimaColeta = agora
	meta.UltimoDiff = diff
	return diff, "", nil
}

func (c *Coletor) coletarEPSS(idx *indice.Indice) (indice.Diff, string, error) {
	meta := idx.Fonte("epss")
	corpo, naoMudou, etag, lastMod, err := c.buscar(c.URLEPSS, meta)
	if err != nil {
		return indice.Diff{}, "", err
	}
	agora := c.Agora()
	if naoMudou {
		meta.UltimaColeta = agora
		meta.UltimoDiff = indice.Diff{Inalterados: len(idx.EPSS)}
		return meta.UltimoDiff, "EPSS sem mudança (304)", nil
	}
	// O arquivo é .csv.gz; aceita também CSV puro (fixtures).
	var leitor io.Reader = bytes.NewReader(corpo)
	if len(corpo) > 2 && corpo[0] == 0x1f && corpo[1] == 0x8b {
		gz, err := gzip.NewReader(leitor)
		if err != nil {
			return indice.Diff{}, "", err
		}
		defer gz.Close()
		leitor = gz
	}
	texto, err := io.ReadAll(leitor)
	if err != nil {
		return indice.Diff{}, "", err
	}
	linhas := strings.Split(string(texto), "\n")
	scoreDate := ""
	novo := map[string]indice.ScoreEPSS{}
	for _, linha := range linhas {
		linha = strings.TrimSpace(linha)
		if linha == "" {
			continue
		}
		if strings.HasPrefix(linha, "#") {
			// #model_version:v2026.06.15,score_date:2026-12-25T12:00:20Z
			for _, parte := range strings.Split(strings.TrimPrefix(linha, "#"), ",") {
				if strings.HasPrefix(parte, "score_date:") {
					scoreDate = strings.TrimPrefix(parte, "score_date:")
				}
			}
			continue
		}
		if strings.HasPrefix(linha, "cve,") {
			continue
		}
		campos := strings.Split(linha, ",")
		if len(campos) < 3 {
			continue
		}
		epss, err1 := strconv.ParseFloat(campos[1], 64)
		pct, err2 := strconv.ParseFloat(campos[2], 64)
		if err1 != nil || err2 != nil {
			continue
		}
		novo[campos[0]] = indice.ScoreEPSS{EPSS: epss, Percentile: pct}
	}
	if scoreDate != "" && scoreDate == meta.Data && len(idx.EPSS) > 0 {
		meta.ETag, meta.LastModified = etag, lastMod
		meta.UltimaColeta = agora
		meta.UltimoDiff = indice.Diff{Inalterados: len(idx.EPSS)}
		return meta.UltimoDiff, "EPSS do mesmo dia (" + scoreDate + "), nada a atualizar", nil
	}
	var diff indice.Diff
	for cve, s := range novo {
		if antigo, ok := idx.EPSS[cve]; !ok {
			diff.Novos++
		} else if antigo != s {
			diff.Atualizados++
		} else {
			diff.Inalterados++
		}
	}
	for cve := range idx.EPSS {
		if _, ok := novo[cve]; !ok {
			diff.Removidos++
		}
	}
	idx.EPSS = novo
	meta.ETag, meta.LastModified = etag, lastMod
	meta.Data = scoreDate
	meta.Contagem = len(novo)
	meta.UltimaColeta = agora
	meta.UltimoDiff = diff
	return diff, "", nil
}

// registroOSVBruto é o formato publicado pelo OSV.
type registroOSVBruto struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases"`
	Summary  string   `json:"summary"`
	Modified string   `json:"modified"`
	Affected []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges   []versao.Faixa `json:"ranges"`
		Versions []string       `json:"versions"`
	} `json:"affected"`
}

func enxugar(bruto []byte) (indice.RegistroOSV, error) {
	var r registroOSVBruto
	if err := json.Unmarshal(bruto, &r); err != nil {
		return indice.RegistroOSV{}, err
	}
	reg := indice.RegistroOSV{
		ID: r.ID, Aliases: r.Aliases, Resumo: r.Summary,
		Modificado: r.Modified, Hash: indice.HashRegistro(bruto),
	}
	for _, a := range r.Affected {
		reg.Afetados = append(reg.Afetados, indice.Afetado{
			Pacote: a.Package.Name, Ecossistema: a.Package.Ecosystem,
			Faixas: a.Ranges, Versoes: a.Versions,
		})
	}
	return reg, nil
}

func (c *Coletor) coletarOSV(idx *indice.Indice, eco string) (indice.Diff, string, error) {
	meta := idx.Fonte("osv-" + eco)
	registros := idx.OSV[eco]
	if registros == nil {
		registros = map[string]indice.RegistroOSV{}
	}
	agora := c.Agora()

	if len(registros) == 0 {
		// Primeira coleta: all.zip do ecossistema.
		corpo, _, etag, lastMod, err := c.buscar(c.BaseOSV+"/"+eco+"/all.zip", nil)
		if err != nil {
			return indice.Diff{}, "", err
		}
		zr, err := zip.NewReader(bytes.NewReader(corpo), int64(len(corpo)))
		if err != nil {
			return indice.Diff{}, "", fmt.Errorf("all.zip inválido: %w", err)
		}
		var diff indice.Diff
		for _, arq := range zr.File {
			if !strings.HasSuffix(arq.Name, ".json") {
				continue
			}
			rc, err := arq.Open()
			if err != nil {
				continue
			}
			bruto, err := io.ReadAll(rc)
			rc.Close()
			if err != nil {
				continue
			}
			reg, err := enxugar(bruto)
			if err != nil || reg.ID == "" {
				continue
			}
			registros[reg.ID] = reg
			diff.Novos++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "osv-" + eco, ID: reg.ID, Tipo: "novo", Quando: agora})
		}
		idx.OSV[eco] = registros
		meta.ETag, meta.LastModified = etag, lastMod
		meta.Contagem = len(registros)
		meta.UltimaColeta = agora
		meta.UltimoDiff = diff
		// Guarda também o ETag do modified_id para a próxima ser condicional.
		if _, _, etagCSV, lastCSV, err := c.buscar(c.BaseOSV+"/"+eco+"/modified_id.csv", nil); err == nil {
			meta.Versao = etagCSV
			meta.Data = lastCSV
		}
		return diff, fmt.Sprintf("OSV %s: primeira coleta via all.zip (%d registros)", eco, len(registros)), nil
	}

	// Incremental: modified_id.csv diz o que mudou.
	metaCSV := &indice.FonteMeta{ETag: meta.Versao, LastModified: meta.Data}
	corpo, naoMudou, etagCSV, lastCSV, err := c.buscar(c.BaseOSV+"/"+eco+"/modified_id.csv", metaCSV)
	if err != nil {
		return indice.Diff{}, "", err
	}
	if naoMudou {
		meta.UltimaColeta = agora
		meta.UltimoDiff = indice.Diff{Inalterados: len(registros)}
		return meta.UltimoDiff, "OSV " + eco + " sem mudança (304)", nil
	}
	leitor := csv.NewReader(bytes.NewReader(corpo))
	leitor.FieldsPerRecord = 2
	linhas, err := leitor.ReadAll()
	if err != nil {
		return indice.Diff{}, "", err
	}
	remoto := map[string]string{} // id -> modified
	for _, l := range linhas {
		if len(l) == 2 {
			remoto[l[1]] = l[0]
		}
	}
	var diff indice.Diff
	var paraBaixar []string
	for id, modificado := range remoto {
		if antigo, ok := registros[id]; !ok {
			paraBaixar = append(paraBaixar, id)
			diff.Novos++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "osv-" + eco, ID: id, Tipo: "novo", Quando: agora})
		} else if antigo.Modificado != modificado {
			paraBaixar = append(paraBaixar, id)
			diff.Atualizados++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "osv-" + eco, ID: id, Tipo: "atualizado", Quando: agora})
		} else {
			diff.Inalterados++
		}
	}
	for id := range registros {
		if _, ok := remoto[id]; !ok {
			delete(registros, id)
			diff.Removidos++
			idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "osv-" + eco, ID: id, Tipo: "removido", Quando: agora})
		}
	}
	sort.Strings(paraBaixar)
	// Baixa só o diff, com concorrência limitada.
	semaforo := make(chan struct{}, 8)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var primeiroErro error
	for _, id := range paraBaixar {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			semaforo <- struct{}{}
			defer func() { <-semaforo }()
			corpo, _, _, _, err := c.buscar(c.BaseOSV+"/"+eco+"/"+id+".json", nil)
			if err != nil {
				mu.Lock()
				if primeiroErro == nil {
					primeiroErro = err
				}
				mu.Unlock()
				return
			}
			reg, err := enxugar(corpo)
			if err != nil {
				return
			}
			mu.Lock()
			registros[reg.ID] = reg
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	if primeiroErro != nil {
		return diff, "", primeiroErro
	}
	idx.OSV[eco] = registros
	meta.Versao, meta.Data = etagCSV, lastCSV
	meta.Contagem = len(registros)
	meta.UltimaColeta = agora
	meta.UltimoDiff = diff
	return diff, "", nil
}
