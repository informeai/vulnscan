package scan

// Leitura de dependências a partir de arquivos .jar já presentes no
// projeto (ex.: aplicação legada Maker/Java com WEB-INF/lib, sem
// pom.xml). Para cada jar, nesta ordem de confiança:
//
//  1. META-INF/maven/**/pom.properties: coordenada Maven exata
//     (groupId:artifactId + version). Jar "shaded"/uber com vários
//     pom.properties gera uma dependência por coordenada encontrada.
//  2. META-INF/MANIFEST.MF: Implementation-Title (ou Vendor) +
//     Implementation-Version/Bundle-Version. O pacote é o título
//     normalizado; VersaoIncerta=true salvo se o título já for uma
//     coordenada "groupId:artifactId", pois título não casa com o
//     índice OSV de forma confiável.
//  3. Nome do arquivo no padrão artifact-versao.jar: pacote=artifact,
//     VersaoIncerta=true (sem groupId não há casamento exato no OSV).
//  4. Sem versão identificável: a dependência entra mesmo assim, com
//     Versao="" e VersaoIncerta=true — jar nenhum some do relatório.
//
// Limitações: jars aninhados dentro de outro jar (BOOT-INF/lib de
// Spring Boot) não são abertos; a busca é recursiva com limites de
// profundidade e quantidade para não varrer árvore infinita.

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxProfundidadeJar = 10  // níveis abaixo do diretório do projeto
	maxJars            = 500 // jars lidos por projeto
	maxEntradasJar     = 10000
	maxLeituraEntrada  = 64 * 1024 // pom.properties/MANIFEST.MF são pequenos
)

// LerJars procura .jar recursivamente em dir (inclui subpastas típicas
// como WEB-INF/lib e lib, e também target/build, onde jar costuma
// estar) e devolve as dependências Maven encontradas. O segundo
// retorno diz se algum jar foi encontrado. Diretórios .git e
// node_modules são pulados; links simbólicos não são seguidos.
func LerJars(dir string) ([]Dependencia, bool) {
	var caminhos []string
	_ = filepath.WalkDir(dir, func(caminho string, entrada os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, errRel := filepath.Rel(dir, caminho)
		if errRel != nil {
			return nil
		}
		profundidade := 0
		if rel != "." {
			profundidade = strings.Count(rel, string(filepath.Separator)) + 1
		}
		if entrada.IsDir() {
			if profundidade > maxProfundidadeJar ||
				entrada.Name() == ".git" || entrada.Name() == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if profundidade > maxProfundidadeJar ||
			entrada.Type()&os.ModeSymlink != 0 ||
			!strings.EqualFold(filepath.Ext(entrada.Name()), ".jar") {
			return nil
		}
		if len(caminhos) >= maxJars {
			return filepath.SkipAll
		}
		caminhos = append(caminhos, caminho)
		return nil
	})
	if len(caminhos) == 0 {
		return nil, false
	}
	sort.Strings(caminhos)
	var deps []Dependencia
	for _, caminho := range caminhos {
		deps = append(deps, lerJar(caminho)...)
	}
	return deps, true
}

// lerJar extrai as dependências de um único jar. Jar ilegível ou
// corrompido cai para a leitura pelo nome do arquivo.
func lerJar(caminho string) []Dependencia {
	nome := filepath.Base(caminho)
	origem := "jar: " + nome
	if leitor, err := zip.OpenReader(caminho); err == nil {
		defer leitor.Close()
		if deps := depsDePomProperties(leitor, origem); len(deps) > 0 {
			return deps
		}
		if dep, ok := depDeManifest(leitor, nome, origem); ok {
			return []Dependencia{dep}
		}
	}
	return []Dependencia{depDeNomeArquivo(nome, origem)}
}

func depJar(pacote, versao, origem string, incerta bool) Dependencia {
	return Dependencia{
		Pacote: pacote, Versao: versao, Ecossistema: "Maven",
		Origem: origem, VersaoIncerta: incerta,
	}
}

// depsDePomProperties lê todo META-INF/maven/**/pom.properties do jar.
func depsDePomProperties(leitor *zip.ReadCloser, origem string) []Dependencia {
	var deps []Dependencia
	for i, arquivo := range leitor.File {
		if i >= maxEntradasJar {
			break
		}
		if !ehPomProperties(arquivo.Name) {
			continue
		}
		props := lerPropriedades(arquivo)
		groupID, artifactID, versao := props["groupid"], props["artifactid"], props["version"]
		switch {
		case groupID != "" && artifactID != "":
			// Coordenada exata; sem version, entra incerta e sem versão.
			deps = append(deps, depJar(groupID+":"+artifactID, versao, origem, versao == ""))
		case artifactID != "":
			deps = append(deps, depJar(artifactID, versao, origem, true))
		}
	}
	return deps
}

func ehPomProperties(nome string) bool {
	nome = strings.ReplaceAll(nome, "\\", "/")
	return strings.HasPrefix(nome, "META-INF/maven/") &&
		strings.HasSuffix(nome, "/pom.properties")
}

// lerPropriedades lê um .properties simples (chave=valor ou chave:valor).
func lerPropriedades(arquivo *zip.File) map[string]string {
	props := map[string]string{}
	dados := lerEntrada(arquivo)
	for _, linha := range strings.Split(dados, "\n") {
		linha = strings.TrimSpace(linha)
		if linha == "" || strings.HasPrefix(linha, "#") || strings.HasPrefix(linha, "!") {
			continue
		}
		chave, valor, ok := strings.Cut(linha, "=")
		if !ok {
			chave, valor, ok = strings.Cut(linha, ":")
		}
		if ok {
			props[strings.ToLower(strings.TrimSpace(chave))] = strings.TrimSpace(valor)
		}
	}
	return props
}

var reCoordenada = regexp.MustCompile(`^[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+$`)

// depDeManifest lê META-INF/MANIFEST.MF. Sem título/vendor nem versão
// utilizáveis, devolve ok=false para cair no nome do arquivo; com
// versão mas sem nome, combina com o artifact do nome do arquivo.
func depDeManifest(leitor *zip.ReadCloser, nomeArquivo, origem string) (Dependencia, bool) {
	var manifest *zip.File
	for i, arquivo := range leitor.File {
		if i >= maxEntradasJar {
			break
		}
		if strings.EqualFold(strings.ReplaceAll(arquivo.Name, "\\", "/"), "META-INF/MANIFEST.MF") {
			manifest = arquivo
			break
		}
	}
	if manifest == nil {
		return Dependencia{}, false
	}
	cabecalhos := lerManifest(lerEntrada(manifest))
	titulo := cabecalhos["implementation-title"]
	if titulo == "" {
		titulo = cabecalhos["bundle-name"]
	}
	if titulo == "" {
		titulo = cabecalhos["implementation-vendor"]
	}
	versao := cabecalhos["implementation-version"]
	if versao == "" {
		versao = cabecalhos["bundle-version"]
	}
	titulo = strings.TrimSpace(titulo)
	versao = strings.TrimSpace(versao)
	if titulo == "" && versao == "" {
		return Dependencia{}, false
	}
	if titulo == "" {
		// Só a versão veio do manifesto: nome pelo arquivo, incerto.
		dep := depDeNomeArquivo(nomeArquivo, origem)
		dep.Versao = versao
		dep.VersaoIncerta = true
		return dep, true
	}
	if reCoordenada.MatchString(titulo) {
		return depJar(titulo, versao, origem, versao == ""), true
	}
	return depJar(normalizarTitulo(titulo), versao, origem, true), true
}

// lerManifest lê os cabeçalhos principais do MANIFEST.MF, juntando
// linhas de continuação (começam com um espaço). Chaves em minúsculas.
func lerManifest(conteudo string) map[string]string {
	cabecalhos := map[string]string{}
	chaveAtual := ""
	for _, linha := range strings.Split(strings.ReplaceAll(conteudo, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(linha, " ") && chaveAtual != "" {
			cabecalhos[chaveAtual] += strings.TrimPrefix(linha, " ")
			continue
		}
		if strings.TrimSpace(linha) == "" {
			break // fim da seção principal; seções por entrada não interessam
		}
		chave, valor, ok := strings.Cut(linha, ":")
		if !ok {
			chaveAtual = ""
			continue
		}
		chaveAtual = strings.ToLower(strings.TrimSpace(chave))
		if _, existe := cabecalhos[chaveAtual]; !existe {
			cabecalhos[chaveAtual] = strings.TrimSpace(valor)
		}
	}
	return cabecalhos
}

var reNaoSlug = regexp.MustCompile(`[^a-z0-9._-]+`)

// normalizarTitulo vira um nome de pacote plausível a partir do título:
// "Apache Commons Lang" -> "apache-commons-lang".
func normalizarTitulo(titulo string) string {
	slug := reNaoSlug.ReplaceAllString(strings.ToLower(strings.TrimSpace(titulo)), "-")
	return strings.Trim(slug, "-._")
}

// artifact-versao.jar, com versão começando em dígito e com ponto
// (1.2, 1.2.3, 1.2.3-SNAPSHOT, 2.0.0.RELEASE...). O artifact é o
// menor prefixo que deixa uma versão válida, para commons-lang3-3.14.0
// virar artifact=commons-lang3, versão=3.14.0.
var reNomeJar = regexp.MustCompile(`(?i)^(.+?)-(\d+\.\d+(?:\.\d+)?(?:[-.][A-Za-z0-9]+)*)\.jar$`)

// Classificadores comuns grudados depois da versão no nome do arquivo.
var classificadoresJar = []string{"-sources", "-javadoc", "-tests", "-test-jar"}

func depDeNomeArquivo(nomeArquivo, origem string) Dependencia {
	if m := reNomeJar.FindStringSubmatch(nomeArquivo); m != nil {
		versao := m[2]
		for _, classificador := range classificadoresJar {
			if strings.HasSuffix(strings.ToLower(versao), classificador) {
				versao = versao[:len(versao)-len(classificador)]
				break
			}
		}
		return depJar(m[1], versao, origem, true)
	}
	// Sem versão identificável: pacote é o nome do jar sem extensão.
	pacote := strings.TrimSuffix(nomeArquivo, filepath.Ext(nomeArquivo))
	return depJar(pacote, "", origem, true)
}

// lerEntrada lê uma entrada do zip com limite de tamanho.
func lerEntrada(arquivo *zip.File) string {
	rc, err := arquivo.Open()
	if err != nil {
		return ""
	}
	defer rc.Close()
	dados, err := io.ReadAll(io.LimitReader(rc, maxLeituraEntrada))
	if err != nil {
		return ""
	}
	return string(dados)
}
