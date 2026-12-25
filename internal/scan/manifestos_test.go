package scan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/versao"
)

func escrever(t *testing.T, dir, nome, conteudo string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, nome), []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func acharDep(deps []Dependencia, eco, pacote string) *Dependencia {
	for i := range deps {
		if deps[i].Ecossistema == eco && deps[i].Pacote == pacote {
			return &deps[i]
		}
	}
	return nil
}

func TestParseManifestosNovos(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "pom.xml", `<project>
  <properties><log4j.version>2.14.1</log4j.version></properties>
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${log4j.version}</version></dependency>
    <dependency><groupId>com.exemplo</groupId><artifactId>sem-prop</artifactId><version>${nao.existe}</version></dependency>
    <dependency><groupId>com.exemplo</groupId><artifactId>literal</artifactId><version>1.0.0</version></dependency>
  </dependencies>
</project>`)
	escrever(t, dir, "packages.lock.json", `{"version":1,"dependencies":{".NETCoreApp,Version=v8.0":{
	  "Newtonsoft.Json":{"type":"Direct","requested":"[13.0.1, )","resolved":"13.0.1"}}}}`)
	escrever(t, dir, "Cargo.lock", "[[package]]\nname = \"openssl\"\nversion = \"0.10.55\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.200\"\n")
	escrever(t, dir, "Gemfile.lock", "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n    puma (6.4.0-x86_64-linux)\n      nio4r (~> 2.0)\n\nPLATFORMS\n  ruby\n")
	escrever(t, dir, "composer.lock", `{"packages":[{"name":"GuzzleHttp/Guzzle","version":"v7.4.0"}],"packages-dev":[]}`)
	escrever(t, dir, "pubspec.lock", "packages:\n  dio:\n    dependency: \"direct main\"\n    description:\n      name: dio\n      url: \"https://pub.dev\"\n    source: hosted\n    version: \"5.3.2\"\nsdks:\n  dart: \">=3.0.0 <4.0.0\"\n")
	escrever(t, dir, "mix.lock", `%{\n  "phoenix": {:hex, :phoenix, "1.7.10", "abc", [:mix], [], "hexpm", "def"},\n}`)

	deps, err := LerDependencias(dir)
	if err != nil {
		t.Fatal(err)
	}
	esperados := []struct {
		eco, pacote, versao string
		incerta             bool
	}{
		{"Maven", "org.apache.logging.log4j:log4j-core", "2.14.1", false},
		{"Maven", "com.exemplo:sem-prop", "", true},
		{"Maven", "com.exemplo:literal", "1.0.0", false},
		{"NuGet", "Newtonsoft.Json", "13.0.1", false},
		{"crates.io", "openssl", "0.10.55", false},
		{"crates.io", "serde", "1.0.200", false},
		{"RubyGems", "rack", "2.2.3", false},
		{"RubyGems", "puma", "6.4.0", false},
		{"Packagist", "guzzlehttp/guzzle", "7.4.0", false},
		{"Pub", "dio", "5.3.2", false},
		{"Hex", "phoenix", "1.7.10", false},
	}
	for _, e := range esperados {
		d := acharDep(deps, e.eco, e.pacote)
		if d == nil {
			t.Errorf("dependência %s/%s não lida (deps: %+v)", e.eco, e.pacote, deps)
			continue
		}
		if d.Versao != e.versao || d.VersaoIncerta != e.incerta {
			t.Errorf("%s/%s: versão %q incerta=%v, esperava %q incerta=%v",
				e.eco, e.pacote, d.Versao, d.VersaoIncerta, e.versao, e.incerta)
		}
	}
}

func TestParseManifestosSemLockIncertos(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "app.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
  <PackageReference Include="Scriban" Version="5.9.0" />
  <PackageReference Include="Exato" Version="[1.2.3]" />
</ItemGroup></Project>`)
	escrever(t, dir, "Cargo.toml", "[dependencies]\nopenssl = \"0.10\"\nserde = { version = \"1.0\", features = [\"derive\"] }\n")
	escrever(t, dir, "composer.json", `{"require":{"php":"^8.1","ext-json":"*","guzzlehttp/guzzle":"^7.4"}}`)
	escrever(t, dir, "pubspec.yaml", "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  dio: ^5.3.0\n")
	escrever(t, dir, "gradle.lockfile", "# lock\norg.apache.commons:commons-lang3:3.12.0=compileClasspath\nempty=annotationProcessor\n")

	deps, err := LerDependencias(dir)
	if err != nil {
		t.Fatal(err)
	}
	if d := acharDep(deps, "NuGet", "Scriban"); d == nil || d.Versao != "5.9.0" || !d.VersaoIncerta {
		t.Errorf("csproj faixa mínima deveria ser incerta: %+v", d)
	}
	if d := acharDep(deps, "NuGet", "Exato"); d == nil || d.VersaoIncerta {
		t.Errorf("csproj [1.2.3] deveria ser exato: %+v", d)
	}
	if d := acharDep(deps, "crates.io", "openssl"); d == nil || !d.VersaoIncerta {
		t.Errorf("Cargo.toml sem lock deveria ser incerto: %+v", d)
	}
	if d := acharDep(deps, "Packagist", "guzzlehttp/guzzle"); d == nil || d.Versao != "7.4" || !d.VersaoIncerta {
		t.Errorf("composer.json errado: %+v", d)
	}
	if acharDep(deps, "Packagist", "php") != nil {
		t.Error("php/ext-* não são pacotes Packagist")
	}
	if d := acharDep(deps, "Pub", "dio"); d == nil || d.Versao != "5.3.0" || !d.VersaoIncerta {
		t.Errorf("pubspec.yaml errado: %+v", d)
	}
	if d := acharDep(deps, "Maven", "org.apache.commons:commons-lang3"); d == nil || d.Versao != "3.12.0" || d.VersaoIncerta {
		t.Errorf("gradle.lockfile errado: %+v", d)
	}
}

func registroFixture(eco, pacote, id, cve, corrigida string) indice.RegistroOSV {
	return indice.RegistroOSV{
		ID: id, Aliases: []string{cve}, Resumo: "falha fixture",
		Afetados: []indice.Afetado{{
			Pacote: pacote, Ecossistema: eco,
			Faixas: []versao.Faixa{{Tipo: "ECOSYSTEM", Eventos: []versao.Evento{{Introduced: "0"}, {Fixed: corrigida}}}},
		}},
	}
}

func TestScanEcossistemasNovosEReact(t *testing.T) {
	idx := indiceFixture(t)
	idx.OSV["Maven"] = map[string]indice.RegistroOSV{
		"GHSA-maven": registroFixture("Maven", "org.apache.logging.log4j:log4j-core", "GHSA-maven", "CVE-2026-1001", "2.17.0"),
	}
	idx.OSV["crates.io"] = map[string]indice.RegistroOSV{
		"RUSTSEC-1": registroFixture("crates.io", "openssl", "RUSTSEC-1", "CVE-2026-1002", "0.10.60"),
	}
	// React/react-dom são pacotes npm: entram pelo ecossistema npm.
	idx.OSV["npm"]["GHSA-react"] = registroFixture("npm", "react", "GHSA-react", "CVE-2026-1003", "18.3.1")
	idx.OSV["npm"]["GHSA-react-dom"] = registroFixture("npm", "react-dom", "GHSA-react-dom", "CVE-2026-1004", "18.3.1")

	dir := t.TempDir()
	escrever(t, dir, "pom.xml", `<project><dependencies>
  <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>
</dependencies></project>`)
	escrever(t, dir, "Cargo.lock", "[[package]]\nname = \"openssl\"\nversion = \"0.10.55\"\n")
	escrever(t, dir, "package.json", `{"dependencies":{"react":"^18.2.0","react-dom":"18.2.0"}}`)
	// Hex presente no projeto, mas não coletado no índice: tem que avisar.
	escrever(t, dir, "mix.lock", `%{"phoenix": {:hex, :phoenix, "1.7.10", "abc", [:mix], [], "hexpm", "def"}}`)

	rel, err := Escanear(idx, dir)
	if err != nil {
		t.Fatal(err)
	}
	porPacote := map[string]Achado{}
	for _, a := range rel.Achados {
		porPacote[a.Pacote] = a
	}
	for pacote, eco := range map[string]string{
		"org.apache.logging.log4j:log4j-core": "Maven",
		"openssl":                             "crates.io",
		"react":                               "npm",
		"react-dom":                           "npm",
	} {
		a, ok := porPacote[pacote]
		if !ok {
			t.Errorf("achado de %s não apareceu: %+v", pacote, rel.Achados)
			continue
		}
		if a.Ecossistema != eco {
			t.Errorf("%s: ecossistema %q, esperava %q", pacote, a.Ecossistema, eco)
		}
	}
	if a := porPacote["react"]; !a.Incerto {
		t.Error("react ^18.2.0 sem lock deveria ser incerto")
	}
	if a := porPacote["react-dom"]; a.Incerto {
		t.Error("react-dom 18.2.0 exato não deveria ser incerto")
	}
	avisouHex := false
	for _, aviso := range rel.Avisos {
		if strings.Contains(aviso, "Hex") && strings.Contains(aviso, "coletar") {
			avisouHex = true
		}
	}
	if !avisouHex {
		t.Errorf("deveria avisar ecossistema Hex não coletado: %v", rel.Avisos)
	}
}
