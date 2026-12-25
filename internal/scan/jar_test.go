package scan

import (
	"archive/zip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

// criarJar monta um .jar (zip) com as entradas dadas em dir/nome.
func criarJar(t *testing.T, dir, nome string, entradas map[string]string) string {
	t.Helper()
	caminho := filepath.Join(dir, nome)
	if err := os.MkdirAll(filepath.Dir(caminho), 0o755); err != nil {
		t.Fatal(err)
	}
	arquivo, err := os.Create(caminho)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(arquivo)
	for entrada, conteudo := range entradas {
		w, err := zw.Create(entrada)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(conteudo)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := arquivo.Close(); err != nil {
		t.Fatal(err)
	}
	return caminho
}

func TestLerJarPomPropertiesExato(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "commons-lang3-3.14.0.jar", map[string]string{
		"META-INF/maven/org.apache.commons/commons-lang3/pom.properties": "# gerado pelo Maven\ngroupId=org.apache.commons\nartifactId=commons-lang3\nversion=3.14.0\n",
		"org/apache/commons/lang3/StringUtils.class":                     "bytecode",
	})

	deps, achou := LerJars(dir)
	if !achou || len(deps) != 1 {
		t.Fatalf("esperava 1 dependência, veio achou=%v deps=%+v", achou, deps)
	}
	dep := deps[0]
	if dep.Pacote != "org.apache.commons:commons-lang3" || dep.Versao != "3.14.0" ||
		dep.Ecossistema != "Maven" || dep.Origem != "jar: commons-lang3-3.14.0.jar" ||
		dep.VersaoIncerta {
		t.Errorf("dependência errada: %+v", dep)
	}
}

func TestLerJarSoNomeComVersao(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "WEB-INF/lib/minha-lib-1.2.3.jar", map[string]string{
		"com/exemplo/Classe.class": "bytecode",
	})

	deps, achou := LerJars(dir)
	if !achou || len(deps) != 1 {
		t.Fatalf("esperava 1 dependência em WEB-INF/lib, veio achou=%v deps=%+v", achou, deps)
	}
	dep := deps[0]
	if dep.Pacote != "minha-lib" || dep.Versao != "1.2.3" || !dep.VersaoIncerta ||
		dep.Ecossistema != "Maven" || dep.Origem != "jar: minha-lib-1.2.3.jar" {
		t.Errorf("dependência errada: %+v", dep)
	}
}

func TestLerJarSemVersaoNaoSome(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "biblioteca.jar", map[string]string{
		"com/exemplo/Classe.class": "bytecode",
	})

	deps, achou := LerJars(dir)
	if !achou || len(deps) != 1 {
		t.Fatalf("jar sem versão deveria estar presente, veio achou=%v deps=%+v", achou, deps)
	}
	dep := deps[0]
	if dep.Pacote != "biblioteca" || dep.Versao != "" || !dep.VersaoIncerta ||
		dep.Ecossistema != "Maven" || dep.Origem != "jar: biblioteca.jar" {
		t.Errorf("dependência errada: %+v", dep)
	}
}

func TestLerJarManifest(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "lib/qualquer.jar", map[string]string{
		"META-INF/MANIFEST.MF": "Manifest-Version: 1.0\r\nImplementation-Title: Apache Commons Lang\r\nImplementation-Version: 3.12.0\r\n\r\n",
	})

	deps, achou := LerJars(dir)
	if !achou || len(deps) != 1 {
		t.Fatalf("esperava 1 dependência, veio achou=%v deps=%+v", achou, deps)
	}
	dep := deps[0]
	if dep.Pacote != "apache-commons-lang" || dep.Versao != "3.12.0" || !dep.VersaoIncerta {
		t.Errorf("dependência errada: %+v", dep)
	}
}

func TestLerJarCorrompidoCaiParaNome(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "quebrado-2.0.1.jar"), []byte("não é zip"), 0o644); err != nil {
		t.Fatal(err)
	}

	deps, achou := LerJars(dir)
	if !achou || len(deps) != 1 {
		t.Fatalf("esperava 1 dependência, veio achou=%v deps=%+v", achou, deps)
	}
	if deps[0].Pacote != "quebrado" || deps[0].Versao != "2.0.1" || !deps[0].VersaoIncerta {
		t.Errorf("dependência errada: %+v", deps[0])
	}
}

func TestLerDependenciasSoComJars(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "WEB-INF/lib/log4j-api-2.20.0.jar", map[string]string{
		"META-INF/maven/org.apache.logging.log4j/log4j-api/pom.properties": "groupId=org.apache.logging.log4j\nartifactId=log4j-api\nversion=2.20.0\n",
	})
	criarJar(t, dir, "WEB-INF/lib/sem-versao.jar", nil)

	deps, err := LerDependencias(dir)
	if err != nil {
		t.Fatalf("projeto só com jars deveria funcionar: %v", err)
	}
	if len(deps) != 2 {
		t.Fatalf("esperava 2 dependências, veio %+v", deps)
	}
}

func indiceMavenFixture(t *testing.T) *indice.Indice {
	t.Helper()
	idx, err := indice.Abrir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	idx.OSV["Maven"] = map[string]indice.RegistroOSV{
		"GHSA-maven": {
			ID: "GHSA-maven", Aliases: []string{"CVE-2026-1111"},
			Resumo: "Falha na lib exemplo",
			Afetados: []indice.Afetado{{
				Pacote: "org.exemplo:lib", Ecossistema: "Maven",
				Faixas: []versao.Faixa{{Tipo: "SEMVER", Eventos: []versao.Evento{{Introduced: "0"}, {Fixed: "2.0.0"}}}},
			}},
		},
	}
	idx.Fonte("osv-Maven").Contagem = 1
	return idx
}

// Jar com coordenada conhecida mas sem versão: achado incerto (o
// pacote tem registro no índice) + aviso. Jar desconhecido sem
// versão: nenhum achado, só o aviso contando os dois.
func TestEscanearJarSemVersao(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "lib.jar", map[string]string{
		"META-INF/maven/org.exemplo/lib/pom.properties": "groupId=org.exemplo\nartifactId=lib\n",
	})
	criarJar(t, dir, "desconhecida.jar", nil)

	rel, err := Escanear(indiceMavenFixture(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rel.Achados) != 1 {
		t.Fatalf("esperava 1 achado incerto, veio %+v", rel.Achados)
	}
	achado := rel.Achados[0]
	if achado.Pacote != "org.exemplo:lib" || achado.Versao != "" || !achado.Incerto {
		t.Errorf("achado deveria ser incerto e sem versão: %+v", achado)
	}
	avisou := false
	for _, aviso := range rel.Avisos {
		if strings.Contains(aviso, "2 jar(s) sem versão") {
			avisou = true
		}
	}
	if !avisou {
		t.Errorf("faltou aviso de jars sem versão: %v", rel.Avisos)
	}
}

// Jar com coordenada e versão exatas casa com o índice normalmente.
func TestEscanearJarComVersaoAfetada(t *testing.T) {
	dir := t.TempDir()
	criarJar(t, dir, "lib-1.5.0.jar", map[string]string{
		"META-INF/maven/org.exemplo/lib/pom.properties": "groupId=org.exemplo\nartifactId=lib\nversion=1.5.0\n",
	})

	rel, err := Escanear(indiceMavenFixture(t), dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rel.Achados) != 1 || rel.Achados[0].Incerto || rel.Achados[0].Corrigida != "2.0.0" {
		t.Errorf("esperava achado confirmado com correção 2.0.0: %+v", rel.Achados)
	}
	if len(rel.Avisos) != 0 {
		t.Errorf("não deveria haver avisos: %v", rel.Avisos)
	}
}
