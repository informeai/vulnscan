package coletor

import (
	"reflect"
	"testing"
)

func TestValidarEcossistemas(t *testing.T) {
	// Vazio: padrão leve.
	got, err := ValidarEcossistemas(nil)
	if err != nil || !reflect.DeepEqual(got, EcossistemasPadrao) {
		t.Errorf("vazio deveria ser o padrão leve: %v %v", got, err)
	}
	// Nomes oficiais e apelidos por linguagem, sem duplicar.
	got, err = ValidarEcossistemas([]string{"Java", "rust", "crates.io", ".NET", "php", "flutter", "elixir", "react"})
	esperado := []string{"Maven", "crates.io", "NuGet", "Packagist", "Pub", "Hex", "npm"}
	if err != nil || !reflect.DeepEqual(got, esperado) {
		t.Errorf("apelidos errados: %v (esperava %v) err=%v", got, esperado, err)
	}
	// todos: lista completa suportada.
	got, err = ValidarEcossistemas([]string{"todos"})
	if err != nil || !reflect.DeepEqual(got, EcossistemasSuportados) {
		t.Errorf("todos errado: %v err=%v", got, err)
	}
	// Desconhecido: erro claro.
	if _, err := ValidarEcossistemas([]string{"Haskell"}); err == nil {
		t.Error("ecossistema desconhecido deveria dar erro")
	}
}
