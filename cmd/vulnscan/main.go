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
		return fmt.Errorf("informe um comando: coletar, escanear ou status")
	}
	switch args[0] {
	case "coletar":
		return cmdColetar(args[1:])
	case "escanear":
		return cmdEscanear(args[1:])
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
  vulnscan coletar [--dados DIR] [--ecossistemas Go,npm,PyPI]
  vulnscan escanear <dir-do-projeto> [--dados DIR] [--json]
  vulnscan status [--dados DIR]

coletar   baixa/atualiza o índice (CISA KEV, EPSS, OSV) só com o diff
escanear  lê go.mod / package.json(+lock) e cruza com o índice, priorizado
status    mostra fontes, contagens e o diff da última coleta`)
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
	ecos := fs.String("ecossistemas", "", "ecossistemas OSV separados por vírgula (padrão Go,npm,PyPI)")
	if err := fs.Parse(args); err != nil {
		return err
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
	var lista []string
	if *ecos != "" {
		lista = strings.Split(*ecos, ",")
	}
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
		fmt.Printf("  %-10s novos %d · atualizados %d · removidos %d · inalterados %d\n",
			nome, d.Novos, d.Atualizados, d.Removidos, d.Inalterados)
	}
	for _, nota := range rel.Notas {
		fmt.Println(" ", nota)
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
	if len(rel.Achados) == 0 {
		fmt.Println("Nenhuma vulnerabilidade conhecida nas dependências declaradas. ✔")
		return nil
	}
	contagem := map[string]int{}
	for _, a := range rel.Achados {
		contagem[a.Severidade]++
		linha := fmt.Sprintf("%-8s %s %s → %s", a.Severidade, a.Pacote, a.Versao, a.ID)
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
			linha += " [incerto: faixa de versão complexa, confira manualmente]"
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
		fmt.Printf("  %-10s %7d registros", nome, f.Contagem)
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
