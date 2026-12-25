// Package scan lê as dependências declaradas de um projeto (go.mod,
// package.json/package-lock.json) e cruza com o índice local,
// enriquecendo com KEV e EPSS. Nada sai da máquina.
package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

// Dependencia declarada num projeto.
type Dependencia struct {
	Pacote      string `json:"pacote"`
	Versao      string `json:"versao"`
	Ecossistema string `json:"ecossistema"` // Go, npm
	Origem      string `json:"origem"`      // go.mod, package-lock.json...
}

// Achado é uma vulnerabilidade encontrada numa dependência.
type Achado struct {
	Pacote      string   `json:"pacote"`
	Versao      string   `json:"versao"`
	Ecossistema string   `json:"ecossistema"`
	ID          string   `json:"id"` // CVE quando houver, senão o ID OSV/GHSA
	Aliases     []string `json:"aliases,omitempty"`
	Resumo      string   `json:"resumo,omitempty"`
	Corrigida   string   `json:"versao_corrigida,omitempty"`
	KEV         bool     `json:"kev_explorado"`
	EPSS        float64  `json:"epss,omitempty"`
	Percentile  float64  `json:"epss_percentile,omitempty"`
	Severidade  string   `json:"severidade"` // CRÍTICO, ALTO, MÉDIO, BAIXO
	Incerto     bool     `json:"incerto,omitempty"`
}

// Relatorio do scan.
type Relatorio struct {
	Projeto      string   `json:"projeto"`
	Dependencias int      `json:"dependencias_analisadas"`
	Achados      []Achado `json:"achados"`
}

// LerDependencias lê go.mod e package.json/package-lock.json do diretório.
func LerDependencias(dir string) ([]Dependencia, error) {
	var deps []Dependencia
	achou := false
	if dados, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		achou = true
		deps = append(deps, lerGoMod(string(dados))...)
	}
	// package-lock tem versões resolvidas; package.json, faixas declaradas.
	if dados, err := os.ReadFile(filepath.Join(dir, "package-lock.json")); err == nil {
		achou = true
		deps = append(deps, lerPackageLock(dados)...)
	} else if dados, err := os.ReadFile(filepath.Join(dir, "package.json")); err == nil {
		achou = true
		deps = append(deps, lerPackageJSON(dados)...)
	}
	if !achou {
		return nil, fmt.Errorf("nenhum go.mod, package.json ou package-lock.json em %s", dir)
	}
	// Remove duplicadas (pacote+versão+ecossistema).
	vistas := map[string]bool{}
	var unicas []Dependencia
	for _, d := range deps {
		chave := d.Ecossistema + "|" + d.Pacote + "|" + d.Versao
		if !vistas[chave] {
			vistas[chave] = true
			unicas = append(unicas, d)
		}
	}
	return unicas, nil
}

func lerGoMod(conteudo string) []Dependencia {
	var deps []Dependencia
	emBloco := false
	for _, linha := range strings.Split(conteudo, "\n") {
		linha = strings.TrimSpace(linha)
		if i := strings.Index(linha, "//"); i >= 0 {
			linha = strings.TrimSpace(linha[:i])
		}
		switch {
		case linha == "require (":
			emBloco = true
			continue
		case emBloco && linha == ")":
			emBloco = false
			continue
		case strings.HasPrefix(linha, "require "):
			linha = strings.TrimSpace(strings.TrimPrefix(linha, "require "))
		case !emBloco:
			continue
		}
		campos := strings.Fields(linha)
		if len(campos) >= 2 {
			deps = append(deps, Dependencia{
				Pacote: campos[0], Versao: campos[1],
				Ecossistema: "Go", Origem: "go.mod",
			})
		}
	}
	return deps
}

func lerPackageJSON(dados []byte) []Dependencia {
	var pkg struct {
		Dependencies    map[string]string `json:"dependencies"`
		DevDependencies map[string]string `json:"devDependencies"`
	}
	if json.Unmarshal(dados, &pkg) != nil {
		return nil
	}
	var deps []Dependencia
	for nome, faixa := range pkg.Dependencies {
		deps = append(deps, Dependencia{Pacote: nome, Versao: limparFaixaNPM(faixa), Ecossistema: "npm", Origem: "package.json"})
	}
	for nome, faixa := range pkg.DevDependencies {
		deps = append(deps, Dependencia{Pacote: nome, Versao: limparFaixaNPM(faixa), Ecossistema: "npm", Origem: "package.json (dev)"})
	}
	return deps
}

func lerPackageLock(dados []byte) []Dependencia {
	var lock struct {
		Packages map[string]struct {
			Version string `json:"version"`
		} `json:"packages"`
		Dependencies map[string]struct {
			Version string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(dados, &lock) != nil {
		return nil
	}
	var deps []Dependencia
	for caminho, p := range lock.Packages {
		if caminho == "" || p.Version == "" {
			continue
		}
		nome := caminho
		if i := strings.LastIndex(caminho, "node_modules/"); i >= 0 {
			nome = caminho[i+len("node_modules/"):]
		}
		deps = append(deps, Dependencia{Pacote: nome, Versao: p.Version, Ecossistema: "npm", Origem: "package-lock.json"})
	}
	for nome, d := range lock.Dependencies {
		if d.Version != "" {
			deps = append(deps, Dependencia{Pacote: nome, Versao: d.Version, Ecossistema: "npm", Origem: "package-lock.json"})
		}
	}
	return deps
}

// limparFaixaNPM extrai a versão base de faixas simples (^1.2.3, ~1.2.3,
// >=1.2.3, 1.2.3). Faixas complexas voltam como estão e o scan marca
// incerteza em vez de fingir precisão.
func limparFaixaNPM(faixa string) string {
	f := strings.TrimSpace(faixa)
	f = strings.TrimPrefix(f, "^")
	f = strings.TrimPrefix(f, "~")
	f = strings.TrimPrefix(f, ">=")
	f = strings.TrimPrefix(f, "=")
	f = strings.TrimSpace(f)
	if i := strings.IndexAny(f, " |<"); i >= 0 {
		f = f[:i]
	}
	return f
}

// Escanear cruza as dependências com o índice e prioriza os achados.
func Escanear(idx *indice.Indice, dir string) (*Relatorio, error) {
	if !idx.Existe() {
		return nil, fmt.Errorf("índice vazio: rode `vulnscan coletar` primeiro")
	}
	deps, err := LerDependencias(dir)
	if err != nil {
		return nil, err
	}
	// Índice invertido pacote -> registros, por ecossistema.
	porPacote := map[string][]indice.RegistroOSV{}
	for eco, registros := range idx.OSV {
		for _, reg := range registros {
			for _, af := range reg.Afetados {
				chave := eco + "|" + af.Pacote
				porPacote[chave] = append(porPacote[chave], reg)
			}
		}
	}
	rel := &Relatorio{Projeto: dir, Dependencias: len(deps)}
	for _, dep := range deps {
		for _, reg := range porPacote[dep.Ecossistema+"|"+dep.Pacote] {
			for _, af := range reg.Afetados {
				if af.Pacote != dep.Pacote {
					continue
				}
				res := versao.Avaliar(dep.Versao, af.Faixas, af.Versoes)
				if !res.Afetada && !res.Incerta {
					continue
				}
				achado := Achado{
					Pacote: dep.Pacote, Versao: dep.Versao, Ecossistema: dep.Ecossistema,
					ID: idPreferido(reg), Aliases: reg.Aliases, Resumo: reg.Resumo,
					Corrigida: res.Corrigida, Incerto: res.Incerta && !res.Afetada,
				}
				for _, alias := range append([]string{reg.ID}, reg.Aliases...) {
					if _, ok := idx.KEV[alias]; ok {
						achado.KEV = true
					}
					if s, ok := idx.EPSS[alias]; ok && s.EPSS > achado.EPSS {
						achado.EPSS = s.EPSS
						achado.Percentile = s.Percentile
					}
				}
				achado.Severidade = severidade(achado)
				rel.Achados = append(rel.Achados, achado)
				break
			}
		}
	}
	// Deduplica o mesmo CVE vindo de registros diferentes (GO- e GHSA-).
	vistos := map[string]bool{}
	var unicos []Achado
	for _, a := range rel.Achados {
		chave := a.Ecossistema + "|" + a.Pacote + "|" + a.Versao + "|" + a.ID
		if !vistos[chave] {
			vistos[chave] = true
			unicos = append(unicos, a)
		}
	}
	rel.Achados = unicos
	sort.Slice(rel.Achados, func(i, j int) bool {
		a, b := rel.Achados[i], rel.Achados[j]
		if ordemSeveridade(a.Severidade) != ordemSeveridade(b.Severidade) {
			return ordemSeveridade(a.Severidade) < ordemSeveridade(b.Severidade)
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		return a.Pacote < b.Pacote
	})
	return rel, nil
}

func idPreferido(reg indice.RegistroOSV) string {
	for _, a := range reg.Aliases {
		if strings.HasPrefix(a, "CVE-") {
			return a
		}
	}
	if strings.HasPrefix(reg.ID, "CVE-") {
		return reg.ID
	}
	return reg.ID
}

func severidade(a Achado) string {
	switch {
	case a.KEV || a.EPSS >= 0.5:
		return "CRÍTICO"
	case a.EPSS >= 0.1:
		return "ALTO"
	case a.EPSS >= 0.01:
		return "MÉDIO"
	default:
		return "BAIXO"
	}
}

func ordemSeveridade(s string) int {
	switch s {
	case "CRÍTICO":
		return 0
	case "ALTO":
		return 1
	case "MÉDIO":
		return 2
	default:
		return 3
	}
}
