package scan

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

func indiceFixture(t *testing.T) *indice.Indice {
	t.Helper()
	idx, err := indice.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	idx.KEV["CVE-2026-0001"] = indice.EntradaKEV{CVE: "CVE-2026-0001"}
	idx.EPSS["CVE-2026-0001"] = indice.ScoreEPSS{EPSS: 0.87, Percentile: 0.99}
	idx.EPSS["CVE-2026-0009"] = indice.ScoreEPSS{EPSS: 0.02, Percentile: 0.5}
	idx.OSV["Go"] = map[string]indice.RegistroOSV{
		"GO-2026-0001": {
			ID: "GO-2026-0001", Aliases: []string{"CVE-2026-0001"},
			Resumo: "Falha explorada no pacote exemplo",
			Afetados: []indice.Afetado{{
				Pacote: "exemplo.com/pacote", Ecossistema: "Go",
				Faixas: []versao.Faixa{{Tipo: "SEMVER", Eventos: []versao.Evento{{Introduced: "0"}, {Fixed: "1.2.5"}}}},
			}},
		},
	}
	idx.OSV["npm"] = map[string]indice.RegistroOSV{
		"GHSA-bbbb": {
			ID: "GHSA-bbbb", Aliases: []string{"CVE-2026-0009"},
			Resumo: "Falha menor na lib JS",
			Afetados: []indice.Afetado{{
				Pacote: "lib-js", Ecossistema: "npm",
				Faixas: []versao.Faixa{{Tipo: "SEMVER", Eventos: []versao.Evento{{Introduced: "0"}, {Fixed: "2.0.0"}}}},
			}},
		},
	}
	idx.Fonte("kev").Contagem = 1
	return idx
}

func TestScanGoModEPackageJSON(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"), []byte(`module exemplo.com/app

go 1.23

require exemplo.com/pacote v1.2.3

require (
	exemplo.com/seguro v3.0.0 // indirect
)
`), 0o644)
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{
  "dependencies": {"lib-js": "^1.5.0", "outra-lib": "4.0.0"}
}`), 0o644)

	rel, err := Escanear(indiceFixture(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Dependencias != 4 {
		t.Errorf("esperava 4 dependências, veio %d", rel.Dependencias)
	}
	if len(rel.Achados) != 2 {
		t.Fatalf("esperava 2 achados: %+v", rel.Achados)
	}
	// Priorização: KEV/EPSS alto primeiro, como CRÍTICO, com correção.
	primeiro := rel.Achados[0]
	if primeiro.Pacote != "exemplo.com/pacote" || primeiro.Severidade != "CRÍTICO" ||
		!primeiro.KEV || primeiro.Corrigida != "1.2.5" || primeiro.ID != "CVE-2026-0001" {
		t.Errorf("achado principal errado: %+v", primeiro)
	}
	if rel.Achados[1].Pacote != "lib-js" || rel.Achados[1].Severidade != "MÉDIO" {
		t.Errorf("segundo achado errado: %+v", rel.Achados[1])
	}
}

func TestScanSemIndice(t *testing.T) {
	idx, err := indice.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Escanear(idx, t.TempDir()); err == nil {
		t.Error("scan sem índice deveria dar erro pedindo coletar")
	}
}

func TestScanVersaoCorrigidaNaoAfeta(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module x\n\nrequire exemplo.com/pacote v1.2.5\n"), 0o644)
	rel, err := Escanear(indiceFixture(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rel.Achados) != 0 {
		t.Errorf("versão corrigida não deveria gerar achado: %+v", rel.Achados)
	}
}
