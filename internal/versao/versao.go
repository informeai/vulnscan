// Package versao compara versões semver (com prefixo v e pré-release
// básico) e avalia faixas afetadas no formato de eventos do OSV.
package versao

import (
	"strconv"
	"strings"
)

// Versao é uma versão semver decomposta.
type Versao struct {
	Partes     [3]int
	PreRelease string
	Original   string
	Valida     bool
}

// Analisar decompõe "v1.2.3-beta.1+build" etc. Versões não-semver
// (ex.: "1.2", "2023.01", "latest") são aceitas de forma tolerante
// quando os componentes são numéricos; o resto marca Valida=false.
func Analisar(s string) Versao {
	v := Versao{Original: s}
	t := strings.TrimSpace(s)
	t = strings.TrimPrefix(t, "v")
	t = strings.TrimPrefix(t, "V")
	if i := strings.Index(t, "+"); i >= 0 {
		t = t[:i]
	}
	if i := strings.Index(t, "-"); i >= 0 {
		v.PreRelease = t[i+1:]
		t = t[:i]
	}
	if t == "" {
		return v
	}
	partes := strings.Split(t, ".")
	if len(partes) > 3 {
		// 1.2.3.4: trata o excedente como pré-release para ordenar antes.
		v.PreRelease = strings.Join(partes[3:], ".")
		partes = partes[:3]
	}
	for i, p := range partes {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return Versao{Original: s}
		}
		v.Partes[i] = n
	}
	v.Valida = true
	return v
}

// Comparar devolve -1, 0 ou 1. Pré-release ordena antes da versão final.
func Comparar(a, b Versao) int {
	for i := 0; i < 3; i++ {
		if a.Partes[i] != b.Partes[i] {
			if a.Partes[i] < b.Partes[i] {
				return -1
			}
			return 1
		}
	}
	return compararPre(a.PreRelease, b.PreRelease)
}

func compararPre(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case ea == nil:
			return -1
		case eb == nil:
			return 1
		default:
			if pa[i] != pb[i] {
				if pa[i] < pb[i] {
					return -1
				}
				return 1
			}
		}
	}
	switch {
	case len(pa) < len(pb):
		return -1
	case len(pa) > len(pb):
		return 1
	}
	return 0
}

// Evento é um evento de faixa do OSV.
type Evento struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty"`
}

// Faixa é um intervalo afetado do OSV.
type Faixa struct {
	Tipo    string   `json:"type"`
	Eventos []Evento `json:"events"`
}

// Resultado da avaliação de uma versão contra faixas/versões explícitas.
type Resultado struct {
	Afetada   bool
	Incerta   bool   // faixa complexa demais para decidir com segurança
	Corrigida string // primeira versão corrigida conhecida, se houver
}

// Avaliar decide se `atual` está numa faixa afetada ou na lista explícita.
func Avaliar(atual string, faixas []Faixa, explicitas []string) Resultado {
	for _, e := range explicitas {
		if e == atual || Analisar(e).Partes == Analisar(atual).Partes && Analisar(atual).Valida && Analisar(e).PreRelease == Analisar(atual).PreRelease {
			return Resultado{Afetada: true}
		}
	}
	v := Analisar(atual)
	if !v.Valida {
		if len(faixas) > 0 {
			return Resultado{Incerta: true}
		}
		return Resultado{}
	}
	var r Resultado
	for _, f := range faixas {
		if f.Tipo == "GIT" {
			r.Incerta = true
			continue
		}
		// Percorre os eventos em ordem montando intervalos
		// [introduced, fixed) ou [introduced, last_affected].
		var inicio *Versao
		fechou := false
		for _, ev := range f.Eventos {
			switch {
			case ev.Introduced != "":
				iv := Analisar(ev.Introduced)
				if ev.Introduced == "0" {
					iv = Versao{Valida: true}
				}
				if !iv.Valida {
					r.Incerta = true
					continue
				}
				inicio = &iv
				fechou = false
			case ev.Fixed != "" && inicio != nil:
				fv := Analisar(ev.Fixed)
				if !fv.Valida {
					r.Incerta = true
					continue
				}
				if Comparar(v, *inicio) >= 0 && Comparar(v, fv) < 0 {
					r.Afetada = true
					if r.Corrigida == "" {
						r.Corrigida = ev.Fixed
					}
				}
				fechou = true
				inicio = nil
			case ev.LastAffected != "" && inicio != nil:
				lv := Analisar(ev.LastAffected)
				if !lv.Valida {
					r.Incerta = true
					continue
				}
				if Comparar(v, *inicio) >= 0 && Comparar(v, lv) <= 0 {
					r.Afetada = true
				}
				fechou = true
				inicio = nil
			case ev.Limit != "":
				// limit só delimita a faixa GIT; em SEMVER, ignora.
			}
		}
		if inicio != nil && !fechou {
			// Intervalo aberto: afetada a partir de introduced, sem correção.
			if Comparar(v, *inicio) >= 0 {
				r.Afetada = true
			}
		}
	}
	if r.Afetada {
		r.Incerta = false
	}
	return r
}
