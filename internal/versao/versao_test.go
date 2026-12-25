package versao

import "testing"

func TestComparar(t *testing.T) {
	casos := []struct {
		a, b string
		quer int
	}{
		{"v1.2.3", "1.2.3", 0},
		{"1.2.3", "1.2.4", -1},
		{"2.0.0", "1.9.9", 1},
		{"1.0.0-beta", "1.0.0", -1},
		{"1.0.0-alpha.1", "1.0.0-alpha.beta", -1},
		{"1.0.0-rc.2", "1.0.0-rc.10", -1},
		{"v0.9", "0.9.0", 0},
	}
	for _, c := range casos {
		if got := Comparar(Analisar(c.a), Analisar(c.b)); got != c.quer {
			t.Errorf("Comparar(%s,%s)=%d, quer %d", c.a, c.b, got, c.quer)
		}
	}
	if Analisar("latest").Valida {
		t.Error("'latest' não deveria ser versão válida")
	}
}

func TestAvaliarFaixas(t *testing.T) {
	faixas := []Faixa{{Tipo: "SEMVER", Eventos: []Evento{
		{Introduced: "0"}, {Fixed: "1.2.5"},
		{Introduced: "2.0.0"}, {LastAffected: "2.0.3"},
	}}}
	if r := Avaliar("v1.2.3", faixas, nil); !r.Afetada || r.Corrigida != "1.2.5" {
		t.Errorf("1.2.3 deveria estar afetada com correção 1.2.5: %+v", r)
	}
	if r := Avaliar("1.2.5", faixas, nil); r.Afetada {
		t.Errorf("1.2.5 é a corrigida, não afetada: %+v", r)
	}
	if r := Avaliar("1.5.0", faixas, nil); r.Afetada {
		t.Errorf("1.5.0 fora dos intervalos: %+v", r)
	}
	if r := Avaliar("2.0.3", faixas, nil); !r.Afetada {
		t.Errorf("2.0.3 é last_affected: %+v", r)
	}
	if r := Avaliar("2.0.4", faixas, nil); r.Afetada {
		t.Errorf("2.0.4 depois do last_affected: %+v", r)
	}
	// Intervalo aberto, sem correção.
	aberta := []Faixa{{Tipo: "ECOSYSTEM", Eventos: []Evento{{Introduced: "3.0.0"}}}}
	if r := Avaliar("3.1.0", aberta, nil); !r.Afetada || r.Corrigida != "" {
		t.Errorf("intervalo aberto: %+v", r)
	}
	// GIT = incerto, nunca finge.
	git := []Faixa{{Tipo: "GIT", Eventos: []Evento{{Introduced: "abc123"}}}}
	if r := Avaliar("1.0.0", git, nil); r.Afetada || !r.Incerta {
		t.Errorf("faixa GIT deveria ser incerta: %+v", r)
	}
	// Lista explícita.
	if r := Avaliar("1.0.0", nil, []string{"0.9.0", "1.0.0"}); !r.Afetada {
		t.Errorf("versão explícita: %+v", r)
	}
}
