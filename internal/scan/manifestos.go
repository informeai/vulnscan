package scan

// Parsers dos manifestos/locks dos ecossistemas além de Go/npm.
// Lock tem versão exata; manifesto sem lock declara faixa — a versão
// base é extraída e a dependência nasce marcada como incerta.

import (
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// limparFaixa generica: devolve (versão base, incerta).
func limparFaixa(faixa string) (string, bool) {
	f := strings.TrimSpace(faixa)
	f = strings.Trim(f, `"'`)
	if f == "" || f == "*" || strings.Contains(f, "${") {
		return "", true
	}
	incerta := false
	// NuGet/Maven: "[1.2.3]" é exato; "[1.0,2.0)" é faixa.
	if strings.HasPrefix(f, "[") && strings.HasSuffix(f, "]") && !strings.Contains(f, ",") {
		return strings.Trim(f, "[]"), false
	}
	f = strings.TrimLeft(f, "[(")
	for _, prefixo := range []string{"^", "~", ">=", "<=", ">", "<", "=", "v"} {
		if strings.HasPrefix(f, prefixo) {
			if prefixo != "v" && prefixo != "=" {
				incerta = true
			}
			f = strings.TrimSpace(strings.TrimPrefix(f, prefixo))
		}
	}
	// Faixas compostas: ">=1.0 <2.0", "1.2.*", "[1.0,2.0)", "1.0 || 2.0".
	if i := strings.IndexAny(f, " |<>,()[]*x"); i >= 0 {
		incerta = true
		f = strings.Trim(f[:i], "v")
	}
	if f == "" {
		return "", true
	}
	return f, incerta
}

func dep(pacote, versao, eco, origem string, incerta bool) Dependencia {
	return Dependencia{Pacote: pacote, Versao: versao, Ecossistema: eco, Origem: origem, VersaoIncerta: incerta}
}

// --- Java / Maven ---

type pomXML struct {
	Properties   map[string]string `xml:"-"`
	Dependencies []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"dependencies>dependency"`
	DependencyManagement []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
	} `xml:"dependencyManagement>dependencies>dependency"`
	PropsBrutas []struct {
		XMLName xml.Name
		Valor   string `xml:",chardata"`
	} `xml:"properties>*"`
}

func lerPom(dados []byte) []Dependencia {
	var pom pomXML
	if xml.Unmarshal(dados, &pom) != nil {
		return nil
	}
	props := map[string]string{}
	for _, p := range pom.PropsBrutas {
		props[p.XMLName.Local] = strings.TrimSpace(p.Valor)
	}
	if len(props) == 0 {
		// encoding/xml nem sempre casa properties>* com nomes pontuados;
		// lê o bloco <properties> por regex como rede de segurança.
		if bloco := regexp.MustCompile(`(?s)<properties>(.*?)</properties>`).FindSubmatch(dados); bloco != nil {
			re := regexp.MustCompile(`<([A-Za-z0-9_.-]+)>([^<]+)</[A-Za-z0-9_.-]+>`)
			for _, m := range re.FindAllSubmatch(bloco[1], -1) {
				props[string(m[1])] = strings.TrimSpace(string(m[2]))
			}
		}
	}
	gerenciadas := map[string]string{}
	for _, d := range pom.DependencyManagement {
		gerenciadas[d.GroupID+":"+d.ArtifactID] = d.Version
	}
	resolver := func(v string) (string, bool) {
		v = strings.TrimSpace(v)
		for strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") {
			nome := v[2 : len(v)-1]
			valor, ok := props[nome]
			if !ok {
				return "", true // propriedade não resolvida: incerto
			}
			v = strings.TrimSpace(valor)
		}
		return limparFaixa(v)
	}
	var deps []Dependencia
	for _, d := range pom.Dependencies {
		nome := strings.TrimSpace(d.GroupID) + ":" + strings.TrimSpace(d.ArtifactID)
		versaoBruta := d.Version
		if strings.TrimSpace(versaoBruta) == "" {
			versaoBruta = gerenciadas[nome]
		}
		versao, incerta := resolver(versaoBruta)
		deps = append(deps, dep(nome, versao, "Maven", "pom.xml", incerta))
	}
	return deps
}

func lerGradleLock(conteudo string) []Dependencia {
	var deps []Dependencia
	for _, linha := range strings.Split(conteudo, "\n") {
		linha = strings.TrimSpace(linha)
		if linha == "" || strings.HasPrefix(linha, "#") || strings.HasPrefix(linha, "empty=") {
			continue
		}
		// group:artifact:version=config1,config2
		if i := strings.Index(linha, "="); i >= 0 {
			linha = linha[:i]
		}
		partes := strings.Split(linha, ":")
		if len(partes) == 3 {
			deps = append(deps, dep(partes[0]+":"+partes[1], partes[2], "Maven", "gradle.lockfile", false))
		}
	}
	return deps
}

// --- .NET / NuGet ---

func lerPackagesLock(dados []byte) []Dependencia {
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
			Version  string `json:"version"`
		} `json:"dependencies"`
	}
	if json.Unmarshal(dados, &lock) != nil {
		return nil
	}
	var deps []Dependencia
	for _, framework := range lock.Dependencies {
		for nome, p := range framework {
			versao := p.Resolved
			if versao == "" {
				versao, _ = limparFaixa(p.Version)
			}
			if versao != "" {
				deps = append(deps, dep(nome, versao, "NuGet", "packages.lock.json", false))
			}
		}
	}
	return deps
}

func lerCsproj(dados []byte) []Dependencia {
	var proj struct {
		Refs []struct {
			Include         string `xml:"Include,attr"`
			Version         string `xml:"Version,attr"`
			VersionOverride string `xml:"VersionOverride,attr"`
			VersionFilho    string `xml:"Version"`
		} `xml:"ItemGroup>PackageReference"`
	}
	if xml.Unmarshal(dados, &proj) != nil {
		return nil
	}
	var deps []Dependencia
	for _, r := range proj.Refs {
		bruta := r.Version
		if bruta == "" {
			bruta = r.VersionOverride
		}
		if bruta == "" {
			bruta = r.VersionFilho
		}
		// NuGet: "1.2.3" é mínimo; "[1.2.3]" é exato.
		exata := strings.HasPrefix(strings.TrimSpace(bruta), "[") && strings.HasSuffix(strings.TrimSpace(bruta), "]")
		versao, incerta := limparFaixa(bruta)
		if !exata && versao != "" {
			incerta = true
		}
		deps = append(deps, dep(r.Include, versao, "NuGet", ".csproj", incerta))
	}
	return deps
}

// --- Rust / crates.io ---

func lerCargoLock(conteudo string) []Dependencia {
	var deps []Dependencia
	var nome, versao string
	flush := func() {
		if nome != "" && versao != "" {
			deps = append(deps, dep(nome, versao, "crates.io", "Cargo.lock", false))
		}
		nome, versao = "", ""
	}
	for _, linha := range strings.Split(conteudo, "\n") {
		linha = strings.TrimSpace(linha)
		switch {
		case linha == "[[package]]":
			flush()
		case strings.HasPrefix(linha, "name = "):
			nome = strings.Trim(strings.TrimPrefix(linha, "name = "), `"`)
		case strings.HasPrefix(linha, "version = "):
			versao = strings.Trim(strings.TrimPrefix(linha, "version = "), `"`)
		}
	}
	flush()
	return deps
}

func lerCargoToml(conteudo string) []Dependencia {
	var deps []Dependencia
	secao := ""
	reVersao := regexp.MustCompile(`version\s*=\s*"([^"]+)"`)
	for _, linha := range strings.Split(conteudo, "\n") {
		linha = strings.TrimSpace(linha)
		if strings.HasPrefix(linha, "[") {
			secao = linha
			continue
		}
		if secao != "[dependencies]" && secao != "[dev-dependencies]" && secao != "[build-dependencies]" {
			continue
		}
		nome, resto, ok := strings.Cut(linha, "=")
		if !ok {
			continue
		}
		nome = strings.Trim(strings.TrimSpace(nome), `"`)
		resto = strings.TrimSpace(resto)
		var faixa string
		if strings.HasPrefix(resto, `"`) {
			faixa = strings.Trim(resto, `"`)
		} else if m := reVersao.FindStringSubmatch(resto); m != nil {
			faixa = m[1]
		}
		if nome == "" || faixa == "" {
			continue
		}
		versao, _ := limparFaixa(faixa)
		// Cargo: "1.2" significa ^1.2 — faixa, não exato.
		deps = append(deps, dep(nome, versao, "crates.io", "Cargo.toml", true))
	}
	return deps
}

// --- Ruby / RubyGems ---

func lerGemfileLock(conteudo string) []Dependencia {
	var deps []Dependencia
	emSpecs := false
	re := regexp.MustCompile(`^    ([A-Za-z0-9_.-]+) \(([^)]+)\)$`)
	for _, linha := range strings.Split(conteudo, "\n") {
		if strings.TrimSpace(linha) == "specs:" {
			emSpecs = true
			continue
		}
		if emSpecs && linha != "" && !strings.HasPrefix(linha, " ") {
			emSpecs = false
		}
		if !emSpecs {
			continue
		}
		if m := re.FindStringSubmatch(strings.TrimRight(linha, "\r")); m != nil {
			versao := strings.Split(m[2], "-")[0] // tira sufixo de plataforma
			deps = append(deps, dep(m[1], versao, "RubyGems", "Gemfile.lock", false))
		}
	}
	return deps
}

// --- PHP / Packagist ---

func lerComposerLock(dados []byte) []Dependencia {
	var lock struct {
		Packages []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages"`
		PackagesDev []struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"packages-dev"`
	}
	if json.Unmarshal(dados, &lock) != nil {
		return nil
	}
	var deps []Dependencia
	for _, lista := range [][]struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}{lock.Packages, lock.PackagesDev} {
		for _, p := range lista {
			versao, _ := limparFaixa(p.Version)
			deps = append(deps, dep(strings.ToLower(p.Name), versao, "Packagist", "composer.lock", false))
		}
	}
	return deps
}

func lerComposerJSON(dados []byte) []Dependencia {
	var c struct {
		Require    map[string]string `json:"require"`
		RequireDev map[string]string `json:"require-dev"`
	}
	if json.Unmarshal(dados, &c) != nil {
		return nil
	}
	var deps []Dependencia
	for _, mapa := range []map[string]string{c.Require, c.RequireDev} {
		for nome, faixa := range mapa {
			if nome == "php" || strings.HasPrefix(nome, "ext-") || strings.HasPrefix(nome, "lib-") {
				continue
			}
			versao, _ := limparFaixa(faixa)
			deps = append(deps, dep(strings.ToLower(nome), versao, "Packagist", "composer.json", true))
		}
	}
	return deps
}

// --- Dart/Flutter / Pub ---

func lerPubspecLock(conteudo string) []Dependencia {
	var deps []Dependencia
	linhas := strings.Split(conteudo, "\n")
	emPackages := false
	nomeAtual := ""
	for _, linha := range linhas {
		if linha == "packages:" {
			emPackages = true
			continue
		}
		if emPackages && linha != "" && !strings.HasPrefix(linha, " ") {
			emPackages = false
		}
		if !emPackages {
			continue
		}
		if strings.HasPrefix(linha, "  ") && !strings.HasPrefix(linha, "    ") {
			nomeAtual = strings.TrimSuffix(strings.TrimSpace(linha), ":")
			continue
		}
		if nomeAtual != "" && strings.HasPrefix(strings.TrimSpace(linha), "version:") {
			versao := strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(linha), "version:")), `"`)
			deps = append(deps, dep(nomeAtual, versao, "Pub", "pubspec.lock", false))
			nomeAtual = ""
		}
	}
	return deps
}

func lerPubspecYaml(conteudo string) []Dependencia {
	var deps []Dependencia
	secao := ""
	for _, linha := range strings.Split(conteudo, "\n") {
		if linha != "" && !strings.HasPrefix(linha, " ") && strings.HasSuffix(strings.TrimSpace(linha), ":") {
			secao = strings.TrimSpace(linha)
			continue
		}
		if secao != "dependencies:" && secao != "dev_dependencies:" {
			continue
		}
		if !strings.HasPrefix(linha, "  ") || strings.HasPrefix(linha, "    ") {
			continue
		}
		nome, faixa, ok := strings.Cut(strings.TrimSpace(linha), ":")
		if !ok || nome == "flutter" {
			continue
		}
		faixa = strings.TrimSpace(faixa)
		if faixa == "" {
			continue // bloco aninhado (sdk/path/git): sem versão de registro
		}
		versao, _ := limparFaixa(faixa)
		deps = append(deps, dep(nome, versao, "Pub", "pubspec.yaml", true))
	}
	return deps
}

// --- Elixir / Hex ---

var reMixLock = regexp.MustCompile(`"([^"]+)":\s*\{:hex,\s*:[A-Za-z0-9_]+,\s*"([^"]+)"`)

func lerMixLock(conteudo string) []Dependencia {
	var deps []Dependencia
	for _, m := range reMixLock.FindAllStringSubmatch(conteudo, -1) {
		deps = append(deps, dep(m[1], m[2], "Hex", "mix.lock", false))
	}
	return deps
}

// lerManifestosNovos lê os manifestos dos ecossistemas novos do
// diretório. Lock vence manifesto do mesmo ecossistema.
func lerManifestosNovos(dir string) (deps []Dependencia, achou bool) {
	ler := func(nome string) (string, bool) {
		dados, err := os.ReadFile(filepath.Join(dir, nome))
		if err != nil {
			return "", false
		}
		achou = true
		return string(dados), true
	}
	// Java: gradle.lockfile (exato) ou pom.xml.
	if conteudo, ok := ler("gradle.lockfile"); ok {
		deps = append(deps, lerGradleLock(conteudo)...)
	} else if conteudo, ok := ler("pom.xml"); ok {
		deps = append(deps, lerPom([]byte(conteudo))...)
	}
	// .NET: packages.lock.json ou *.csproj.
	if conteudo, ok := ler("packages.lock.json"); ok {
		deps = append(deps, lerPackagesLock([]byte(conteudo))...)
	} else {
		projetos, _ := filepath.Glob(filepath.Join(dir, "*.csproj"))
		sort.Strings(projetos)
		for _, caminho := range projetos {
			if dados, err := os.ReadFile(caminho); err == nil {
				achou = true
				deps = append(deps, lerCsproj(dados)...)
			}
		}
	}
	// Rust: Cargo.lock ou Cargo.toml.
	if conteudo, ok := ler("Cargo.lock"); ok {
		deps = append(deps, lerCargoLock(conteudo)...)
	} else if conteudo, ok := ler("Cargo.toml"); ok {
		deps = append(deps, lerCargoToml(conteudo)...)
	}
	// Ruby: Gemfile.lock.
	if conteudo, ok := ler("Gemfile.lock"); ok {
		deps = append(deps, lerGemfileLock(conteudo)...)
	}
	// PHP: composer.lock ou composer.json.
	if conteudo, ok := ler("composer.lock"); ok {
		deps = append(deps, lerComposerLock([]byte(conteudo))...)
	} else if conteudo, ok := ler("composer.json"); ok {
		deps = append(deps, lerComposerJSON([]byte(conteudo))...)
	}
	// Dart/Flutter: pubspec.lock ou pubspec.yaml.
	if conteudo, ok := ler("pubspec.lock"); ok {
		deps = append(deps, lerPubspecLock(conteudo)...)
	} else if conteudo, ok := ler("pubspec.yaml"); ok {
		deps = append(deps, lerPubspecYaml(conteudo)...)
	}
	// Elixir: mix.lock.
	if conteudo, ok := ler("mix.lock"); ok {
		deps = append(deps, lerMixLock(conteudo)...)
	}
	return deps, achou
}
