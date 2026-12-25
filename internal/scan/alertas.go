package scan

// Alertas: cruza o diff da última coleta (idx.Mudancas) com as
// dependências do projeto. Reaproveita Escanear: um alerta é um achado
// do scan cujo ID/aliases (expandidos pelos registros OSV locais, para
// casar GO-/GHSA- com o CVE e vice-versa) aparecem nas mudanças como
// "novo" ou "atualizado". Mudanças "removido" são ignoradas.
//
// Limitação honesta: mudança que só existe no NVD/KEV, sem registro OSV
// local ligando o CVE a um pacote, não vira alerta (a ficha do NVD não
// guarda CPEs afetados) — a nota devolvida diz quantas mudanças houve,
// para isso não passar silencioso.

import (
	"fmt"
	"sort"
	"strings"

	"github.com/informeai/vulnscan/internal/indice"
)

// Alerta é uma mudança da última coleta que afeta uma dependência.
type Alerta struct {
	Mudanca     indice.Mudanca `json:"mudanca"`
	Pacote      string         `json:"pacote"`
	Versao      string         `json:"versao"`
	Ecossistema string         `json:"ecossistema"`
	ID          string         `json:"id"` // CVE quando houver, senão o ID OSV/GHSA
	KEV         bool           `json:"kev_explorado"`
	EPSS        float64        `json:"epss,omitempty"`
	Resumo      string         `json:"resumo"`
}

// Alertas devolve os alertas do projeto em dir a partir do diff da
// última coleta, ordenados com KEV primeiro e depois EPSS decrescente.
// O segundo retorno é uma nota explicativa (inclusive quando não há
// diff registrado ou quando nada do diff afeta o projeto).
func Alertas(idx *indice.Indice, dir string) ([]Alerta, string, error) {
	if idx == nil {
		return nil, "", fmt.Errorf("índice nulo")
	}
	// Valida o projeto antes: diretório errado é erro, mesmo sem diff.
	if _, err := LerDependencias(dir); err != nil {
		return nil, "", err
	}
	if len(idx.Mudancas) == 0 {
		return nil, "sem diff registrado: rode `vulnscan coletar` (a coleta grava o diff que os alertas cruzam com o projeto)", nil
	}

	novas, atualizadas, removidas := 0, 0, 0
	var relevantes []indice.Mudanca
	for _, m := range idx.Mudancas {
		switch strings.ToLower(m.Tipo) {
		case "novo":
			novas++
			relevantes = append(relevantes, m)
		case "atualizado":
			atualizadas++
			relevantes = append(relevantes, m)
		case "removido":
			removidas++
		}
	}
	resumoDiff := fmt.Sprintf("diff de %d mudança(s) (%d nova(s), %d atualizada(s), %d removida(s) ignorada(s))",
		len(idx.Mudancas), novas, atualizadas, removidas)
	if len(relevantes) == 0 {
		return nil, resumoDiff + ": nenhuma mudança nova/atualizada para cruzar com o projeto", nil
	}

	rel, err := Escanear(idx, dir)
	if err != nil {
		return nil, "", err
	}

	// Expande cada mudança para todos os IDs equivalentes no OSV local
	// (ex.: mudança "GO-2026-0001" casa com achado "CVE-2026-0001" e
	// mudança KEV/NVD "CVE-..." casa com achado GHSA-...).
	porID := mudancasPorIDEquivalente(idx, relevantes)

	var alertas []Alerta
	for _, achado := range rel.Achados {
		mudanca, ok := melhorMudanca(achado, porID)
		if !ok {
			continue
		}
		alerta := Alerta{
			Mudanca: mudanca, Pacote: achado.Pacote, Versao: achado.Versao,
			Ecossistema: achado.Ecossistema, ID: achado.ID,
			KEV:  achado.KEV || strings.EqualFold(mudanca.Fonte, "kev"),
			EPSS: achado.EPSS,
		}
		alerta.Resumo = resumoAlerta(alerta, achado)
		alertas = append(alertas, alerta)
	}
	sort.Slice(alertas, func(i, j int) bool {
		a, b := alertas[i], alertas[j]
		if a.KEV != b.KEV {
			return a.KEV
		}
		if a.EPSS != b.EPSS {
			return a.EPSS > b.EPSS
		}
		if a.Pacote != b.Pacote {
			return a.Pacote < b.Pacote
		}
		return a.ID < b.ID
	})

	if len(alertas) == 0 {
		return nil, resumoDiff + ", nenhuma afeta o projeto", nil
	}
	return alertas, fmt.Sprintf("%s; %d afeta(m) o projeto", resumoDiff, len(alertas)), nil
}

// mudancasPorIDEquivalente mapeia cada ID (o da mudança e os
// equivalentes via OSV) para as mudanças que o alcançam.
func mudancasPorIDEquivalente(idx *indice.Indice, mudancas []indice.Mudanca) map[string][]indice.Mudanca {
	// id -> chaves de registro OSV que o contêm; registro -> seus IDs.
	registrosPorID := map[string][]string{}
	idsDoRegistro := map[string][]string{}
	for eco, registros := range idx.OSV {
		for _, reg := range registros {
			chave := eco + "|" + reg.ID
			ids := append([]string{reg.ID}, reg.Aliases...)
			idsDoRegistro[chave] = ids
			for _, id := range ids {
				registrosPorID[id] = append(registrosPorID[id], chave)
			}
		}
	}
	porID := map[string][]indice.Mudanca{}
	for _, m := range mudancas {
		equivalentes := map[string]bool{m.ID: true}
		for _, chave := range registrosPorID[m.ID] {
			for _, id := range idsDoRegistro[chave] {
				equivalentes[id] = true
			}
		}
		for id := range equivalentes {
			porID[id] = append(porID[id], m)
		}
	}
	return porID
}

// melhorMudanca escolhe, entre as mudanças que alcançam o achado, a
// mais importante: KEV antes de OSV antes de NVD; "novo" antes de
// "atualizado".
func melhorMudanca(achado Achado, porID map[string][]indice.Mudanca) (indice.Mudanca, bool) {
	var melhor indice.Mudanca
	achou := false
	for _, id := range append([]string{achado.ID}, achado.Aliases...) {
		for _, m := range porID[id] {
			if !achou || prioridadeMudanca(m) < prioridadeMudanca(melhor) {
				melhor, achou = m, true
			}
		}
	}
	return melhor, achou
}

func prioridadeMudanca(m indice.Mudanca) int {
	fonte := 2 // nvd e outras
	switch {
	case strings.EqualFold(m.Fonte, "kev"):
		fonte = 0
	case strings.HasPrefix(strings.ToLower(m.Fonte), "osv"):
		fonte = 1
	}
	tipo := 1
	if strings.EqualFold(m.Tipo, "novo") {
		tipo = 0
	}
	return fonte*2 + tipo
}

func resumoAlerta(a Alerta, achado Achado) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s em %s afeta %s %s (%s)",
		a.ID, a.Mudanca.Tipo, a.Mudanca.Fonte, a.Pacote, a.Versao, a.Ecossistema)
	if achado.Corrigida != "" {
		fmt.Fprintf(&b, "; corrigida em %s", achado.Corrigida)
	}
	if a.KEV {
		b.WriteString("; explorado conhecido (KEV)")
	}
	if a.EPSS > 0 {
		fmt.Fprintf(&b, "; EPSS %.4f", a.EPSS)
	}
	if achado.Incerto {
		b.WriteString("; versão incerta (faixa declarada, sem lock)")
	}
	if achado.Resumo != "" {
		fmt.Fprintf(&b, " — %s", achado.Resumo)
	}
	return b.String()
}
