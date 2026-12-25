package coletor

// Coleta do NVD (National Vulnerability Database, API 2.0), opcional e
// separada do Coletar padrão: a base completa tem centenas de milhares
// de CVEs e a API sem chave é lenta (rate limit baixo), então aqui a
// coleta é sempre incremental por data de modificação
// (lastModStartDate/lastModEndDate):
//
//   - sem histórico (primeira coleta): só os modificados nos últimos
//     DiasIniciais dias (padrão 30). NÃO baixa a base completa.
//   - com histórico: da fim da última janela (meta "nvd", campo Data,
//     em RFC3339) até agora.
//   - janelas de no máximo 120 dias (limite da API), paginação
//     resultsPerPage=2000/startIndex, pausa entre requisições
//     (padrão 6s sem chave, 0.6s com chave) e backoff em 403/429/5xx
//     respeitando Retry-After.
//
// A chave de API (opcional, gratuita no site do NVD) vai só no header
// apiKey: nunca é gravada no índice, no meta, em notas ou em erros.
//
// Como o Coletar existente, ColetarNVD salva o índice no fim (só em
// caso de sucesso: em erro, o meta não avança e nada é salvo, para a
// próxima tentativa recobrir a mesma janela). As mudanças são
// ACRESCENTADAS a idx.Mudancas (a lista não é limpa aqui), para poder
// rodar depois do Coletar padrão na mesma coleta e o comando alertas
// enxergar o diff de todas as fontes.
//
// Limitações honestas: registros removidos/rejeitados no NVD não são
// detectados como remoção (a janela é por modificados; um CVE rejeitado
// volta como "atualizado" com a descrição de rejeição). A ficha guardada
// não inclui CPEs/configurações afetadas, então o NVD sozinho não diz
// qual pacote é afetado — esse cruzamento continua sendo do OSV.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/informeai/vulnscan/internal/indice"
)

// URLNVD é a base da API 2.0 de CVEs do NVD.
const URLNVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"

const (
	nvdResultadosPorPagina = 2000 // máximo aceito pela API
	nvdJanelaMaxima        = 120 * 24 * time.Hour
	nvdMaxReferencias      = 50 // teto guardado por ficha
)

// OpcoesNVD configura uma coleta do NVD. O zero value é utilizável:
// base oficial, sem chave, pausa padrão e janela inicial de 30 dias.
type OpcoesNVD struct {
	BaseURL string // padrão URLNVD
	Chave   string // apiKey opcional; nunca gravada/logada
	// Pausa entre requisições: 0 = padrão (6s sem chave, 0.6s com
	// chave); negativa = sem pausa (testes); positiva = valor dado.
	Pausa time.Duration
	// DiasIniciais é a janela da primeira coleta (sem histórico):
	// quantos dias de modificados baixar. <= 0 = 30.
	DiasIniciais int
	// MaxTentativas por requisição em 403/429/5xx (total, incluindo a
	// primeira). <= 0 = 4.
	MaxTentativas int
	Agora         func() time.Time // padrão: Coletor.Agora ou time.Now
	Cliente       *http.Client     // padrão: Coletor.Cliente
	Dormir        func(time.Duration)
}

// ColetarNVD atualiza idx.NVD com os CVEs modificados desde a última
// coleta NVD (ou nos últimos DiasIniciais dias, na primeira).
// Devolve o diff, uma nota legível e o erro, se houver. Salva o índice
// no fim em caso de sucesso (como Coletar).
func (c *Coletor) ColetarNVD(idx *indice.Indice, op OpcoesNVD) (indice.Diff, string, error) {
	if idx == nil {
		return indice.Diff{}, "", fmt.Errorf("índice nulo")
	}
	if idx.NVD == nil {
		idx.NVD = map[string]indice.FichaCVE{}
	}
	if idx.Meta.Fontes == nil {
		idx.Meta.Fontes = map[string]*indice.FonteMeta{}
	}
	base := op.BaseURL
	if base == "" {
		base = URLNVD
	}
	agoraFn := op.Agora
	if agoraFn == nil && c != nil {
		agoraFn = c.Agora
	}
	if agoraFn == nil {
		agoraFn = time.Now
	}
	cliente := op.Cliente
	if cliente == nil && c != nil {
		cliente = c.Cliente
	}
	if cliente == nil {
		cliente = &http.Client{Timeout: 10 * time.Minute}
	}
	dormir := op.Dormir
	if dormir == nil {
		dormir = time.Sleep
	}
	maxTentativas := op.MaxTentativas
	if maxTentativas <= 0 {
		maxTentativas = 4
	}
	pausa, semPausa := pausaNVD(op)
	agora := agoraFn().UTC()

	meta := idx.Fonte("nvd")
	inicio, primeira, err := inicioJanelaNVD(meta, agora, op.DiasIniciais)
	if err != nil {
		return indice.Diff{}, "", err
	}
	if !inicio.Before(agora) {
		return indice.Diff{}, fmt.Sprintf(
			"NVD já coletado até %s; nada a buscar", meta.Data), nil
	}

	n := &coletaNVD{
		base: base, chave: op.Chave, cliente: cliente, dormir: dormir,
		pausa: pausa, semPausa: semPausa, maxTentativas: maxTentativas,
	}
	var diff indice.Diff
	processados := map[string]bool{} // mesmo CVE em 2 janelas/páginas conta 1x
	for janelaInicio := inicio; janelaInicio.Before(agora); {
		janelaFim := janelaInicio.Add(nvdJanelaMaxima)
		if janelaFim.After(agora) {
			janelaFim = agora
		}
		if err := n.coletarJanela(idx, janelaInicio, janelaFim, agora, processados, &diff); err != nil {
			// Meta não avança e nada é salvo: a próxima tentativa
			// recobre a janela inteira (hash deduplica o que já veio).
			return diff, "", fmt.Errorf("NVD: %w", err)
		}
		janelaInicio = janelaFim
	}

	meta.Data = agora.Format(time.RFC3339) // fim da janela, p/ incremental
	meta.Contagem = len(idx.NVD)
	meta.UltimaColeta = agora
	meta.UltimoDiff = diff
	idx.Meta.UltimaColeta = agora
	if err := idx.Salvar(); err != nil {
		return diff, "", err
	}

	nota := fmt.Sprintf("NVD: janela %s a %s, %d requisição(ões), %d novo(s), %d atualizado(s), %d inalterado(s); %d fichas no índice",
		inicio.Format("2006-01-02"), agora.Format("2006-01-02"),
		n.requisicoes, diff.Novos, diff.Atualizados, diff.Inalterados, len(idx.NVD))
	if primeira {
		nota += fmt.Sprintf(" (primeira coleta: só modificados dos últimos %d dias; a base completa do NVD não é baixada)", diasIniciais(op.DiasIniciais))
	}
	if op.Chave == "" {
		nota += " (sem chave de API: pausa de 6s entre requisições; uma chave gratuita do NVD acelera)"
	}
	return diff, nota, nil
}

func diasIniciais(d int) int {
	if d <= 0 {
		return 30
	}
	return d
}

// inicioJanelaNVD decide o começo da janela: fim da última coleta
// (meta.Data em RFC3339) ou, sem histórico, agora-DiasIniciais.
func inicioJanelaNVD(meta *indice.FonteMeta, agora time.Time, dias int) (time.Time, bool, error) {
	if meta.Data != "" {
		fim, err := time.Parse(time.RFC3339, meta.Data)
		if err != nil {
			return time.Time{}, false, fmt.Errorf(
				"meta nvd com Data inválida %q (esperado RFC3339, fim da última janela): %w", meta.Data, err)
		}
		return fim.UTC(), false, nil
	}
	return agora.Add(-time.Duration(diasIniciais(dias)) * 24 * time.Hour), true, nil
}

func pausaNVD(op OpcoesNVD) (pausa time.Duration, semPausa bool) {
	switch {
	case op.Pausa < 0:
		return 0, true
	case op.Pausa > 0:
		return op.Pausa, false
	case op.Chave != "":
		return 600 * time.Millisecond, false
	default:
		return 6 * time.Second, false
	}
}

type coletaNVD struct {
	base, chave   string
	cliente       *http.Client
	dormir        func(time.Duration)
	pausa         time.Duration
	semPausa      bool
	maxTentativas int
	requisicoes   int
	jaRequisitou  bool
}

func (n *coletaNVD) coletarJanela(idx *indice.Indice, inicio, fim, agora time.Time, processados map[string]bool, diff *indice.Diff) error {
	startIndex := 0
	for {
		pagina, err := n.buscarPagina(inicio, fim, startIndex)
		if err != nil {
			return err
		}
		if len(pagina.Vulnerabilities) == 0 {
			if startIndex < pagina.TotalResults {
				return fmt.Errorf("página vazia em startIndex=%d com totalResults=%d", startIndex, pagina.TotalResults)
			}
			return nil
		}
		for _, item := range pagina.Vulnerabilities {
			ficha := fichaDeCVE(item.CVE)
			if ficha.ID == "" || processados[ficha.ID] {
				continue
			}
			processados[ficha.ID] = true
			antiga, existe := idx.NVD[ficha.ID]
			switch {
			case !existe:
				diff.Novos++
				idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "nvd", ID: ficha.ID, Tipo: "novo", Quando: agora})
			case antiga.Hash != ficha.Hash:
				diff.Atualizados++
				idx.Mudancas = append(idx.Mudancas, indice.Mudanca{Fonte: "nvd", ID: ficha.ID, Tipo: "atualizado", Quando: agora})
			default:
				diff.Inalterados++
			}
			idx.NVD[ficha.ID] = ficha
		}
		startIndex += len(pagina.Vulnerabilities)
		if startIndex >= pagina.TotalResults {
			return nil
		}
	}
}

// buscarPagina faz uma requisição paginada, com pausa entre
// requisições e backoff em 403/429/5xx (Retry-After respeitado).
func (n *coletaNVD) buscarPagina(inicio, fim time.Time, startIndex int) (*respostaNVD, error) {
	u, err := url.Parse(n.base)
	if err != nil {
		return nil, fmt.Errorf("BaseURL inválida: %w", err)
	}
	q := u.Query()
	q.Set("lastModStartDate", inicio.Format("2006-01-02T15:04:05.000"))
	q.Set("lastModEndDate", fim.Format("2006-01-02T15:04:05.000"))
	q.Set("resultsPerPage", strconv.Itoa(nvdResultadosPorPagina))
	q.Set("startIndex", strconv.Itoa(startIndex))
	u.RawQuery = q.Encode()

	var ultimoErro error
	for tentativa := 0; tentativa < n.maxTentativas; tentativa++ {
		if n.jaRequisitou && !n.semPausa && n.pausa > 0 {
			n.dormir(n.pausa)
		}
		n.jaRequisitou = true
		n.requisicoes++

		req, err := http.NewRequest(http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "vulnscan/0.1 (+https://github.com/informeai/vulnscan)")
		req.Header.Set("Accept", "application/json")
		if n.chave != "" {
			req.Header.Set("apiKey", n.chave) // só no header; nunca gravada
		}
		resp, err := n.cliente.Do(req)
		if err != nil {
			return nil, err // erro de rede: não adianta insistir aqui
		}
		corpo, errLeitura := io.ReadAll(io.LimitReader(resp.Body, 256<<20))
		resp.Body.Close()
		if errLeitura != nil {
			return nil, errLeitura
		}
		if resp.StatusCode == http.StatusOK {
			var pagina respostaNVD
			if err := json.Unmarshal(corpo, &pagina); err != nil {
				return nil, fmt.Errorf("resposta do NVD inválida: %w", err)
			}
			return &pagina, nil
		}
		ultimoErro = erroHTTPNVD(resp.StatusCode, corpo, n.chave != "")
		if !retentavelNVD(resp.StatusCode) {
			return nil, ultimoErro
		}
		if tentativa+1 < n.maxTentativas {
			if espera := n.esperaRetry(tentativa, resp.Header.Get("Retry-After")); espera > 0 {
				n.dormir(espera)
			}
		}
	}
	return nil, fmt.Errorf("%w (persistiu após %d tentativas)", ultimoErro, n.maxTentativas)
}

func retentavelNVD(status int) bool {
	switch status {
	case http.StatusForbidden, http.StatusTooManyRequests, // rate limit do NVD
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func erroHTTPNVD(status int, corpo []byte, comChave bool) error {
	trecho := strings.TrimSpace(string(corpo))
	if len(trecho) > 200 {
		trecho = trecho[:200] + "…"
	}
	msg := fmt.Sprintf("HTTP %d do NVD", status)
	if trecho != "" {
		msg += ": " + trecho
	}
	if status == http.StatusForbidden || status == http.StatusTooManyRequests {
		if comChave {
			msg += " (rate limit ou chave inválida; confira a chave sem colá-la em logs)"
		} else {
			msg += " (rate limit sem chave; tente depois ou use uma chave gratuita do NVD)"
		}
	}
	return fmt.Errorf("%s", msg)
}

// esperaRetry: Retry-After (segundos ou data HTTP) manda, com teto de
// 120s; sem ele, backoff exponencial a partir de max(pausa, 2s), teto
// de 60s. Sem pausa (testes), espera zero.
func (n *coletaNVD) esperaRetry(tentativa int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if seg, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && seg >= 0 {
			return minDur(time.Duration(seg)*time.Second, 120*time.Second)
		}
		if quando, err := http.ParseTime(retryAfter); err == nil {
			if d := time.Until(quando); d > 0 {
				return minDur(d, 120*time.Second)
			}
			return 0
		}
	}
	if n.semPausa {
		return 0
	}
	base := n.pausa
	if base < 2*time.Second {
		base = 2 * time.Second
	}
	return minDur(base<<tentativa, 60*time.Second)
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}

// --- formato da resposta NVD 2.0 (só os campos usados) ---

type respostaNVD struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE cveNVD `json:"cve"`
	} `json:"vulnerabilities"`
}

type cveNVD struct {
	ID           string `json:"id"`
	Published    string `json:"published"`
	LastModified string `json:"lastModified"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics struct {
		V31 []metricaCVSS `json:"cvssMetricV31"`
		V30 []metricaCVSS `json:"cvssMetricV30"`
		V2  []metricaCVSS `json:"cvssMetricV2"`
	} `json:"metrics"`
	Weaknesses []struct {
		Description []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"description"`
	} `json:"weaknesses"`
	References []struct {
		URL string `json:"url"`
	} `json:"references"`
}

type metricaCVSS struct {
	Type     string `json:"type"`         // Primary, Secondary
	BaseSev  string `json:"baseSeverity"` // só no CVSS v2 (fora do cvssData)
	CVSSData struct {
		Version      string  `json:"version"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"` // v3.x
	} `json:"cvssData"`
}

func fichaDeCVE(cve cveNVD) indice.FichaCVE {
	ficha := indice.FichaCVE{
		ID:         strings.TrimSpace(cve.ID),
		Publicado:  cve.Published,
		Modificado: cve.LastModified,
	}
	for _, d := range cve.Descriptions {
		if d.Lang == "en" {
			ficha.Descricao = d.Value
			break
		}
		if ficha.Descricao == "" {
			ficha.Descricao = d.Value
		}
	}
	// CVSS: prefere v3.1, depois v3.0, depois v2; dentro da versão,
	// a métrica Primary (do NVD) antes das Secondary (de terceiros).
	for _, grupo := range [][]metricaCVSS{cve.Metrics.V31, cve.Metrics.V30, cve.Metrics.V2} {
		if len(grupo) == 0 {
			continue
		}
		m := grupo[0]
		for _, cand := range grupo {
			if strings.EqualFold(cand.Type, "Primary") {
				m = cand
				break
			}
		}
		ficha.CVSS = m.CVSSData.BaseScore
		ficha.CVSSVersao = m.CVSSData.Version
		ficha.Severidade = strings.ToUpper(m.CVSSData.BaseSeverity)
		if ficha.Severidade == "" {
			ficha.Severidade = strings.ToUpper(m.BaseSev)
		}
		break
	}
	vistosCWE := map[string]bool{}
	for _, w := range cve.Weaknesses {
		for _, d := range w.Description {
			valor := strings.TrimSpace(d.Value)
			// Descarta NVD-CWE-noinfo/NVD-CWE-Other: não é CWE de verdade.
			if strings.HasPrefix(valor, "CWE-") && !vistosCWE[valor] {
				vistosCWE[valor] = true
				ficha.CWEs = append(ficha.CWEs, valor)
			}
		}
	}
	sort.Strings(ficha.CWEs)
	vistasRef := map[string]bool{}
	for _, r := range cve.References {
		u := strings.TrimSpace(r.URL)
		if u != "" && !vistasRef[u] && len(ficha.Referencias) < nvdMaxReferencias {
			vistasRef[u] = true
			ficha.Referencias = append(ficha.Referencias, u)
		}
	}
	bruto, _ := json.Marshal(ficha) // Hash ainda vazio: forma canônica
	ficha.Hash = indice.HashRegistro(bruto)
	return ficha
}

// FichaEnriquecida monta a ficha legível (pt-BR) de um CVE a partir do
// índice local: descrição/CVSS/CWE/referências do NVD, KEV (com prazo)
// e EPSS. ok=false quando não há ficha do NVD local para o CVE — nesse
// caso o texto traz o que houver (KEV/EPSS) e a orientação de coletar.
// Nada sai da máquina.
func FichaEnriquecida(idx *indice.Indice, cveID string) (string, bool) {
	id := strings.ToUpper(strings.TrimSpace(cveID))
	if idx == nil || id == "" {
		return "CVE não informado.", false
	}
	ficha, temFicha := idx.NVD[id]
	kev, temKEV := idx.KEV[id]
	epss, temEPSS := idx.EPSS[id]

	var b strings.Builder
	fmt.Fprintf(&b, "%s\n", id)
	if temFicha {
		if ficha.Descricao != "" {
			fmt.Fprintf(&b, "Descrição: %s\n", ficha.Descricao)
		} else {
			b.WriteString("Descrição: (sem descrição no NVD)\n")
		}
		if ficha.CVSSVersao != "" {
			fmt.Fprintf(&b, "CVSS %.1f (v%s)%s\n", ficha.CVSS, ficha.CVSSVersao, severidadePT(ficha.Severidade))
		} else {
			b.WriteString("CVSS: não informado no NVD\n")
		}
		if len(ficha.CWEs) > 0 {
			fmt.Fprintf(&b, "CWE: %s\n", strings.Join(ficha.CWEs, ", "))
		} else {
			b.WriteString("CWE: não informado\n")
		}
		if ficha.Publicado != "" {
			fmt.Fprintf(&b, "Publicado: %s", dataCurta(ficha.Publicado))
			if ficha.Modificado != "" {
				fmt.Fprintf(&b, " · modificado: %s", dataCurta(ficha.Modificado))
			}
			b.WriteString("\n")
		}
	}
	if temKEV {
		fmt.Fprintf(&b, "KEV: sim — explorado conhecido (adicionado em %s", ouNaoInformado(kev.DataAdicion))
		if kev.Prazo != "" {
			fmt.Fprintf(&b, ", prazo de correção %s", kev.Prazo)
		}
		if strings.EqualFold(kev.Ransomware, "Known") {
			b.WriteString(", uso em ransomware conhecido")
		}
		b.WriteString(")\n")
	} else {
		b.WriteString("KEV: não consta no catálogo local\n")
	}
	if temEPSS {
		fmt.Fprintf(&b, "EPSS: %.4f (%.1f%% de probabilidade estimada de exploração; percentil %.1f%%)\n",
			epss.EPSS, epss.EPSS*100, epss.Percentile*100)
	} else {
		b.WriteString("EPSS: sem score no índice local\n")
	}
	if pacotes := pacotesAfetadosOSV(idx, id); len(pacotes) > 0 {
		fmt.Fprintf(&b, "Pacotes afetados (OSV local): %s\n", strings.Join(pacotes, ", "))
	}
	if temFicha && len(ficha.Referencias) > 0 {
		const limite = 10
		b.WriteString("Referências:\n")
		for i, ref := range ficha.Referencias {
			if i >= limite {
				fmt.Fprintf(&b, "  … e mais %d\n", len(ficha.Referencias)-limite)
				break
			}
			fmt.Fprintf(&b, "  - %s\n", ref)
		}
	}
	if !temFicha {
		fmt.Fprintf(&b, "Sem ficha do NVD no índice local para %s: rode `vulnscan coletar --nvd` para buscar os CVEs modificados recentemente (a coleta é incremental; CVEs antigos podem não entrar na janela inicial).\n", id)
		return strings.TrimRight(b.String(), "\n"), false
	}
	return strings.TrimRight(b.String(), "\n"), true
}

func severidadePT(sev string) string {
	switch strings.ToUpper(sev) {
	case "CRITICAL":
		return " — severidade CRITICAL (crítica)"
	case "HIGH":
		return " — severidade HIGH (alta)"
	case "MEDIUM":
		return " — severidade MEDIUM (média)"
	case "LOW":
		return " — severidade LOW (baixa)"
	case "NONE":
		return " — severidade NONE (nenhuma)"
	case "":
		return ""
	default:
		return " — severidade " + sev
	}
}

func dataCurta(s string) string {
	if len(s) >= 10 {
		return s[:10]
	}
	return s
}

func ouNaoInformado(s string) string {
	if s == "" {
		return "data não informada"
	}
	return s
}

// pacotesAfetadosOSV lista "ecossistema:pacote" dos registros OSV
// locais cujo ID/aliases incluem o CVE (teto de 10, ordenado).
func pacotesAfetadosOSV(idx *indice.Indice, cveID string) []string {
	vistos := map[string]bool{}
	var pacotes []string
	for eco, registros := range idx.OSV {
		for _, reg := range registros {
			relacionado := reg.ID == cveID
			for _, alias := range reg.Aliases {
				if alias == cveID {
					relacionado = true
				}
			}
			if !relacionado {
				continue
			}
			for _, af := range reg.Afetados {
				nome := eco + ":" + af.Pacote
				if !vistos[nome] {
					vistos[nome] = true
					pacotes = append(pacotes, nome)
				}
			}
		}
	}
	sort.Strings(pacotes)
	if len(pacotes) > 10 {
		pacotes = append(pacotes[:10], fmt.Sprintf("… e mais %d", len(pacotes)-10))
	}
	return pacotes
}
