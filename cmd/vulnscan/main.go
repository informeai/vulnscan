// vulnscan: identificação defensiva de vulnerabilidades com dados
// públicos (CISA KEV, EPSS, OSV.dev), coletados de forma incremental
// e cruzados localmente com as dependências do projeto. Offline após
// coletar; nada do projeto sai da máquina.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/informeai/vulnscan/internal/coletor"
	"github.com/informeai/vulnscan/internal/indice"
	"github.com/informeai/vulnscan/internal/scan"
)

func main() {
	if err := rodar(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "vulnscan:", err)
		os.Exit(1)
	}
}

func rodar(args []string) error {
	if len(args) == 0 {
		uso()
		return fmt.Errorf("informe um comando: coletar, escanear, explicar, perguntar, analisar, alertas, cve ou status")
	}
	switch args[0] {
	case "coletar":
		return cmdColetar(args[1:])
	case "escanear":
		return cmdEscanear(args[1:])
	case "explicar":
		return cmdExplicar(args[1:])
	case "perguntar":
		return cmdPerguntar(args[1:])
	case "analisar":
		return cmdAnalisar(args[1:])
	case "alertas":
		return cmdAlertas(args[1:])
	case "cve":
		return cmdCVE(args[1:])
	case "status":
		return cmdStatus(args[1:])
	case "-h", "--help", "ajuda":
		uso()
		return nil
	default:
		uso()
		return fmt.Errorf("comando desconhecido: %s", args[0])
	}
}

func uso() {
	fmt.Println(`vulnscan — vulnerabilidades das suas dependências, com dados públicos e tudo local

Uso:
  vulnscan coletar [--dados DIR] [--ecossistemas Go,npm,PyPI] [--nvd]
  vulnscan escanear <dir-do-projeto> [--dados DIR] [--json]
  vulnscan explicar <dir> [--sem-modelo] [--modelo-url URL] [--modelo NOME]
  vulnscan perguntar "<pergunta>" [--sem-modelo]
  vulnscan analisar <dir> [--sem-modelo]
  vulnscan alertas <dir>
  vulnscan cve CVE-AAAA-NNNN
  vulnscan status [--dados DIR]

coletar   baixa/atualiza o índice (CISA KEV, EPSS, OSV; --nvd inclui NVD) só com o diff
escanear  lê os manifestos (e .jar) do projeto e cruza com o índice, priorizado
explicar  scan + modelo local explica/prioriza citando CVE/KEV/EPSS
perguntar busca semântica no índice + resposta do modelo local com fontes
analisar  regras CWE no código-fonte + revisão do modelo local
alertas   o que mudou na última coleta e afeta este projeto
cve       ficha local do CVE (NVD) enriquecida com KEV/EPSS
status    mostra fontes, contagens e o diff da última coleta

Modelo local (opcional): Ollama em http://localhost:11434 por padrão
(qwen2.5-coder:3b; embedding multilingual-e5-small). Sem modelo, a busca
cai para lexical e --sem-modelo mostra só contexto/trechos.

Ecossistemas OSV: Go, npm (inclui React), PyPI, Maven (Java), NuGet (.NET),
crates.io (Rust), RubyGems (Ruby), Packagist (PHP), Pub (Dart/Flutter),
Hex (Elixir). Padrão leve: Go,npm,PyPI. "todos" coleta todos — atenção:
npm e Maven são grandes na primeira coleta (centenas de milhares /
milhares de registros); Pub e Hex são pequenos.`)
}

func abrirIndice(dados string) (*indice.Indice, error) {
	if dados == "" {
		var err error
		dados, err = indice.DirPadrao()
		if err != nil {
			return nil, err
		}
	}
	return indice.Abrir(dados)
}

func cmdColetar(args []string) error {
	fs := flag.NewFlagSet("coletar", flag.ContinueOnError)
	dados := fs.String("dados", "", "diretório do índice (padrão: config do usuário)")
	ecos := fs.String("ecossistemas", "", "ecossistemas OSV separados por vírgula, ou \"todos\" (padrão leve Go,npm,PyPI; npm/Maven são grandes)")
	comNVD := fs.Bool("nvd", false, "incluir a ficha completa do NVD (incremental; sem chave é mais lento)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var lista []string
	if *ecos != "" {
		lista = strings.Split(*ecos, ",")
	}
	lista, err := coletor.ValidarEcossistemas(lista)
	if err != nil {
		return err
	}
	if len(lista) == len(coletor.EcossistemasSuportados) {
		fmt.Println("Coletando TODOS os ecossistemas: a primeira coleta do npm e do Maven é grande; as seguintes são só o diff.")
	}
	idx, err := abrirIndice(*dados)
	if err != nil {
		return err
	}
	destravar, err := idx.Travar()
	if err != nil {
		return err
	}
	defer destravar()
	rel, err := coletor.Novo().Coletar(idx, lista)
	if err != nil {
		return err
	}
	nomes := make([]string, 0, len(rel.Fontes))
	for nome := range rel.Fontes {
		nomes = append(nomes, nome)
	}
	sort.Strings(nomes)
	fmt.Println("Coleta concluída (só o diff foi baixado/gravado):")
	for _, nome := range nomes {
		d := rel.Fontes[nome]
		fmt.Printf("  %-16s novos %d · atualizados %d · removidos %d · inalterados %d\n",
			nome, d.Novos, d.Atualizados, d.Removidos, d.Inalterados)
	}
	for _, nota := range rel.Notas {
		fmt.Println(" ", nota)
	}
	if *comNVD {
		diff, nota, err := coletor.Novo().ColetarNVD(idx, coletor.OpcoesNVD{Chave: os.Getenv("NVD_API_KEY")})
		if err != nil {
			return fmt.Errorf("NVD: %w (o restante da coleta foi gravado)", err)
		}
		fmt.Printf("  %-16s novos %d · atualizados %d · removidos %d · inalterados %d\n",
			"nvd", diff.Novos, diff.Atualizados, diff.Removidos, diff.Inalterados)
		if nota != "" {
			fmt.Println(" ", nota)
		}
	}
	fmt.Println("Índice em", idx.Dir)
	return nil
}

func cmdEscanear(args []string) error {
	fs := flag.NewFlagSet("escanear", flag.ContinueOnError)
	dados := fs.String("dados", "", "diretório do índice")
	saidaJSON := fs.Bool("json", false, "saída estruturada em JSON")
	// Aceita a flag antes ou depois do diretório.
	var resto []string
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			resto = append(resto, a)
		} else {
			resto = append([]string{a}, resto...)
		}
	}
	// flag.Parse para no primeiro posicional; reorganiza: flags primeiro.
	var flags, posicionais []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			if (a == "--dados" || a == "-dados") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			posicionais = append(posicionais, a)
		}
	}
	_ = resto
	if err := fs.Parse(flags); err != nil {
		return err
	}
	dir := "."
	if len(posicionais) > 0 {
		dir = posicionais[0]
	}
	idx, err := abrirIndice(*dados)
	if err != nil {
		return err
	}
	rel, err := scan.Escanear(idx, dir)
	if err != nil {
		return err
	}
	if *saidaJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(rel)
	}
	fmt.Printf("Projeto: %s\nDependências analisadas: %d\n\n", rel.Projeto, rel.Dependencias)
	for _, aviso := range rel.Avisos {
		fmt.Println("⚠", aviso)
	}
	if len(rel.Avisos) > 0 {
		fmt.Println()
	}
	if len(rel.Achados) == 0 {
		fmt.Println("Nenhuma vulnerabilidade conhecida nas dependências declaradas. ✔")
		return nil
	}
	contagem := map[string]int{}
	for _, a := range rel.Achados {
		contagem[a.Severidade]++
		linha := fmt.Sprintf("%-8s [%s] %s %s → %s", a.Severidade, a.Ecossistema, a.Pacote, a.Versao, a.ID)
		if a.KEV {
			linha += " (KEV: explorado de verdade)"
		}
		if a.EPSS > 0 {
			linha += fmt.Sprintf(" (EPSS %.2f)", a.EPSS)
		}
		if a.Corrigida != "" {
			linha += " corrigir para " + a.Corrigida
		}
		if a.Incerto {
			linha += " [incerto: versão/faixa não exata, confira manualmente]"
		}
		fmt.Println(linha)
		if a.Resumo != "" {
			fmt.Println("         ", a.Resumo)
		}
	}
	fmt.Printf("\nResumo: %d achado(s) — %d crítico(s), %d alto(s), %d médio(s), %d baixo(s).\n",
		len(rel.Achados), contagem["CRÍTICO"], contagem["ALTO"], contagem["MÉDIO"], contagem["BAIXO"])
	return nil
}

func cmdStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dados := fs.String("dados", "", "diretório do índice")
	if err := fs.Parse(args); err != nil {
		return err
	}
	idx, err := abrirIndice(*dados)
	if err != nil {
		return err
	}
	fmt.Println("Índice em", idx.Dir)
	if !idx.Existe() {
		fmt.Println("Vazio: rode `vulnscan coletar` para baixar as fontes.")
		return nil
	}
	nomes := make([]string, 0, len(idx.Meta.Fontes))
	for nome := range idx.Meta.Fontes {
		nomes = append(nomes, nome)
	}
	sort.Strings(nomes)
	for _, nome := range nomes {
		f := idx.Meta.Fontes[nome]
		fmt.Printf("  %-16s %7d registros", nome, f.Contagem)
		if f.Versao != "" && !strings.HasPrefix(nome, "osv-") {
			fmt.Printf(" · versão %s", f.Versao)
		}
		if f.Data != "" && !strings.HasPrefix(nome, "osv-") {
			fmt.Printf(" · data %s", f.Data)
		}
		if !f.UltimaColeta.IsZero() {
			fmt.Printf(" · última coleta %s (diff: +%d ~%d -%d)",
				f.UltimaColeta.Format("2006-01-02 15:04"), f.UltimoDiff.Novos, f.UltimoDiff.Atualizados, f.UltimoDiff.Removidos)
		}
		fmt.Println()
	}
	return nil
}
