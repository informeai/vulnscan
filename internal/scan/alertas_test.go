package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

// projetoFixture: go.mod com pacote vulnerável + package.json com
// lib-js e outra-lib vulneráveis (ver indiceFixture).
func projetoFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module exemplo.com/app\n\ngo 1.23\n\nrequire exemplo.com/pacote v1.2.3\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "package.json"),
		[]byte(`{"dependencies": {"lib-js": "1.5.0", "outra-lib": "4.0.0"}}`), 0o644)
	return dir
}

func mudanca(fonte, id, tipo string) indice.Mudanca {
	return indice.Mudanca{Fonte: fonte, ID: id, Tipo: tipo,
		Quando: time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)}
}

func TestAlertasDiffAfetandoProjeto(t *testing.T) {
	idx := indiceFixture(t)
	// outra-lib com EPSS maior que lib-js, para testar ordenação.
	idx.EPSS["CVE-2026-0010"] = indice.ScoreEPSS{EPSS: 0.5, Percentile: 0.9}
	idx.OSV["npm"]["GHSA-cccc"] = indice.RegistroOSV{
		ID: "GHSA-cccc", Aliases: []string{"CVE-2026-0010"},
		Resumo: "Falha média na outra lib",
		Afetados: []indice.Afetado{{
			Pacote: "outra-lib", Ecossistema: "npm",
			Faixas: []versao.Faixa{{Tipo: "SEMVER", Eventos: []versao.Evento{{Introduced: "0"}, {Fixed: "4.1.0"}}}},
		}},
	}
	idx.Mudancas = []indice.Mudanca{
		mudanca("nvd", "CVE-2026-0009", "atualizado"),   // lib-js, via CVE
		mudanca("osv-npm", "GHSA-cccc", "novo"),         // outra-lib, via ID OSV
		mudanca("kev", "CVE-2026-0001", "novo"),         // pacote Go, KEV novo
		mudanca("osv-Go", "GO-2026-0001", "atualizado"), // mesmo achado Go
		mudanca("nvd", "CVE-2026-7777", "novo"),         // não afeta o projeto
		mudanca("kev", "CVE-2026-0009", "removido"),     // removido: ignorado
	}

	alertas, nota, err := Alertas(idx, projetoFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(alertas) != 3 {
		t.Fatalf("esperava 3 alertas: %+v (nota %q)", alertas, nota)
	}
	// KEV primeiro; depois EPSS decrescente (0.5 antes de 0.02).
	if alertas[0].ID != "CVE-2026-0001" || !alertas[0].KEV ||
		alertas[0].Pacote != "exemplo.com/pacote" || alertas[0].Mudanca.Fonte != "kev" {
		t.Errorf("primeiro alerta deveria ser o KEV novo do pacote Go: %+v", alertas[0])
	}
	if alertas[1].ID != "CVE-2026-0010" || alertas[2].ID != "CVE-2026-0009" {
		t.Errorf("ordenação por EPSS errada: %+v", alertas)
	}
	if !strings.Contains(alertas[0].Resumo, "novo em kev") ||
		!strings.Contains(alertas[0].Resumo, "corrigida em 1.2.5") {
		t.Errorf("resumo pobre: %q", alertas[0].Resumo)
	}
	if !strings.Contains(nota, "6 mudança") || !strings.Contains(nota, "3 afeta") {
		t.Errorf("nota errada: %q", nota)
	}
}

func TestAlertasKEVNovoMarcaKEV(t *testing.T) {
	idx := indiceFixture(t)
	// CVE da lib-js entrou no KEV nesta coleta (mudança kev), mesmo que
	// o achado do scan ainda não reflita: o alerta marca KEV.
	idx.Mudancas = []indice.Mudanca{mudanca("kev", "CVE-2026-0009", "novo")}
	alertas, _, err := Alertas(idx, projetoFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(alertas) != 1 || !alertas[0].KEV || alertas[0].Pacote != "lib-js" {
		t.Fatalf("alerta KEV novo errado: %+v", alertas)
	}
}

func TestAlertasDiffNaoAfetaProjeto(t *testing.T) {
	idx := indiceFixture(t)
	idx.Mudancas = []indice.Mudanca{
		mudanca("nvd", "CVE-2026-7777", "novo"),
		mudanca("kev", "CVE-2026-0001", "removido"), // removido não alerta
	}
	alertas, nota, err := Alertas(idx, projetoFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(alertas) != 0 {
		t.Fatalf("não deveria alertar: %+v", alertas)
	}
	if !strings.Contains(nota, "nenhuma afeta o projeto") {
		t.Errorf("nota deveria dizer que nada afeta: %q", nota)
	}
}

func TestAlertasSemDiff(t *testing.T) {
	idx := indiceFixture(t)
	idx.Mudancas = nil
	alertas, nota, err := Alertas(idx, projetoFixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if len(alertas) != 0 || !strings.Contains(nota, "sem diff registrado") ||
		!strings.Contains(nota, "coletar") {
		t.Errorf("sem diff: alertas=%v nota=%q", alertas, nota)
	}
	// Diretório sem manifesto continua sendo erro, mesmo sem diff.
	if _, _, err := Alertas(idx, t.TempDir()); err == nil {
		t.Error("projeto sem manifesto deveria dar erro")
	}
}
