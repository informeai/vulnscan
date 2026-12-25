package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/informeai/vulnscan/internal/analise"
	"github.com/informeai/vulnscan/internal/busca"
	"github.com/informeai/vulnscan/internal/coletor"
	"github.com/informeai/vulnscan/internal/modelo"
	"github.com/informeai/vulnscan/internal/scan"
)

// separarFlags permite flags antes ou depois dos posicionais.
// comValor lista as flags que consomem o próximo argumento.
func separarFlags(args []string, comValor ...string) (flags, posicionais []string) {
	consome := map[string]bool{}
	for _, f := range comValor {
		consome[f] = true
		consome["-"+f] = true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" {
			flags = append(flags, a)
			nome := strings.TrimLeft(strings.SplitN(a, "=", 2)[0], "-")
			if consome[nome] && !strings.Contains(a, "=") && i+1 < len(args) {
				i++
				flags = append(flags, args[i])
			}
		} else {
			posicionais = append(posicionais, a)
		}
	}
	return flags, posicionais
}

type opcoesModelo struct {
	dados         *string
	modeloURL     *string
	modeloNome    *string
	embeddingURL  *string
	embeddingNome *string
	semModelo     *bool
}

func registrarFlagsModelo(fs *flag.FlagSet) *opcoesModelo {
	o := &opcoesModelo{}
	o.dados = fs.String("dados", "", "diretório do índice")
	o.modeloURL = fs.String("modelo-url", "", "URL do servidor de modelo local (padrão http://localhost:11434; /v1 = OpenAI-compatível)")
	o.modeloNome = fs.String("modelo", "", "modelo de chat (padrão qwen2.5-coder:3b)")
	o.embeddingURL = fs.String("embedding-url", "", "URL do servidor de embeddings (padrão: mesma do modelo)")
	o.embeddingNome = fs.String("embedding-modelo", "", "modelo de embedding (padrão multilingual-e5-small)")
	o.semModelo = fs.Bool("sem-modelo", false, "não chama o modelo; mostra só o contexto/trechos")
	return o
}

func (o *opcoesModelo) config() modelo.Config {
	return modelo.Config{URL: *o.modeloURL, Modelo: *o.modeloNome, ModeloEmbedding: *o.embeddingNome}
}

func (o *opcoesModelo) configEmbedding() modelo.Config {
	url := *o.embeddingURL
	if url == "" {
		url = *o.modeloURL
	}
	return modelo.Config{URL: url, Modelo: *o.modeloNome, ModeloEmbedding: *o.embeddingNome}
}

const sistemaEspecialista = "Você é um especialista defensivo em vulnerabilidades. " +
	"Responda em português brasileiro, direto e prático. Use SOMENTE os dados do contexto " +
	"(achados, CVE, KEV, EPSS, trechos do índice); não invente CVE, versão ou número. " +
	"Cite os IDs (CVE/GHSA/CWE) ao afirmar algo. Priorize pelo risco real: KEV (explorado) " +
	"e EPSS alto primeiro. Se o contexto não bastar, diga o que falta."

func cmdExplicar(args []string) error {
	fs := flag.NewFlagSet("explicar", flag.ContinueOnError)
	o := registrarFlagsModelo(fs)
	flags, pos := separarFlags(args, "dados", "modelo-url", "modelo", "embedding-url", "embedding-modelo")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	dir := "."
	if len(pos) > 0 {
		dir = pos[0]
	}
	idx, err := abrirIndice(*o.dados)
	if err != nil {
		return err
	}
	rel, err := scan.Escanear(idx, dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Projeto: %s\nDependências analisadas: %d\n", rel.Projeto, rel.Dependencias)
	for _, aviso := range rel.Avisos {
		fmt.Fprintf(&b, "Aviso: %s\n", aviso)
	}
	if len(rel.Achados) == 0 {
		b.WriteString("Nenhuma vulnerabilidade conhecida nas dependências declaradas.\n")
	}
	for _, a := range rel.Achados {
		fmt.Fprintf(&b, "- %s [%s] %s %s -> %s", a.Severidade, a.Ecossistema, a.Pacote, a.Versao, a.ID)
		if a.KEV {
			b.WriteString(" (KEV: explorado de verdade)")
		}
		if a.EPSS > 0 {
			fmt.Fprintf(&b, " (EPSS %.2f)", a.EPSS)
		}
		if a.Corrigida != "" {
			b.WriteString(" corrigir para " + a.Corrigida)
		}
		if a.Incerto {
			b.WriteString(" [incerto]")
		}
		b.WriteString("\n")
		if a.Resumo != "" {
			fmt.Fprintf(&b, "  %s\n", a.Resumo)
		}
	}
	// Trechos do índice relevantes aos achados (busca semântica/lexical).
	if len(rel.Achados) > 0 {
		termos := []string{}
		vistos := map[string]bool{}
		for _, a := range rel.Achados {
			if !vistos[a.ID] {
				vistos[a.ID] = true
				termos = append(termos, a.ID+" "+a.Pacote)
			}
			if len(termos) >= 5 {
				break
			}
		}
		if resultados, err := busca.Buscar(idx, strings.Join(termos, " "), 5, o.configEmbedding()); err == nil && len(resultados) > 0 {
			b.WriteString("\nTrechos do índice:\n")
			for _, r := range resultados {
				fmt.Fprintf(&b, "- [%s] %s: %s\n", r.Fonte, r.Titulo, truncar(r.Texto, 400))
			}
		}
	}
	contexto := b.String()
	if *o.semModelo {
		fmt.Println(contexto)
		return nil
	}
	resposta, err := o.config().Conversar(sistemaEspecialista,
		"Explique e priorize estes achados para a equipe, dizendo o que corrigir primeiro e por quê.\n\n"+contexto)
	if err != nil {
		fmt.Println(contexto)
		return fmt.Errorf("modelo local indisponível (contexto acima; use --sem-modelo para só o contexto): %w", err)
	}
	fmt.Println(resposta)
	return nil
}

func cmdPerguntar(args []string) error {
	fs := flag.NewFlagSet("perguntar", flag.ContinueOnError)
	o := registrarFlagsModelo(fs)
	flags, pos := separarFlags(args, "dados", "modelo-url", "modelo", "embedding-url", "embedding-modelo")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	pergunta := strings.Join(pos, " ")
	if strings.TrimSpace(pergunta) == "" {
		return fmt.Errorf("informe a pergunta: vulnscan perguntar \"o que sabemos sobre injeção SQL?\"")
	}
	idx, err := abrirIndice(*o.dados)
	if err != nil {
		return err
	}
	// Indexa vetores se houver endpoint; falha aqui não impede a busca lexical.
	if n, err := busca.Indexar(idx, o.configEmbedding()); err == nil && n > 0 {
		fmt.Fprintf(os.Stderr, "(índice vetorial: %d documento(s) vetorizado(s))\n", n)
	}
	resultados, err := busca.Buscar(idx, pergunta, 8, o.configEmbedding())
	if err != nil {
		return err
	}
	var b strings.Builder
	if len(resultados) == 0 {
		b.WriteString("Nenhum trecho relevante no índice local. Rode `vulnscan coletar` (e `--nvd`) para ampliar a base.\n")
	}
	via := ""
	for _, r := range resultados {
		via = r.Via
		fmt.Fprintf(&b, "- [%s] %s (score %.2f)\n  %s\n", r.Fonte, r.Titulo, r.Score, truncar(r.Texto, 600))
	}
	trechos := b.String()
	if *o.semModelo {
		fmt.Printf("Trechos encontrados (busca %s):\n%s", via, trechos)
		return nil
	}
	resposta, err := o.config().Conversar(sistemaEspecialista,
		"Pergunta: "+pergunta+"\n\nTrechos do índice local:\n"+trechos+"\nResponda citando as fontes/IDs dos trechos.")
	if err != nil {
		fmt.Printf("Trechos encontrados (busca %s):\n%s", via, trechos)
		return fmt.Errorf("modelo local indisponível (trechos acima): %w", err)
	}
	fmt.Println(resposta)
	fmt.Printf("\n(Fontes: busca %s no índice local, %d trecho(s))\n", via, len(resultados))
	return nil
}

func cmdAnalisar(args []string) error {
	fs := flag.NewFlagSet("analisar", flag.ContinueOnError)
	o := registrarFlagsModelo(fs)
	flags, pos := separarFlags(args, "dados", "modelo-url", "modelo", "embedding-url", "embedding-modelo")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	dir := "."
	if len(pos) > 0 {
		dir = pos[0]
	}
	achados, err := analise.Analisar(dir)
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Análise heurística de código em %s (regras CWE transparentes; pode gerar falso positivo e não prova vulnerabilidade):\n", dir)
	if len(achados) == 0 {
		b.WriteString("Nenhum padrão conhecido encontrado nos arquivos analisados. ✔ (heurística não garante ausência)\n")
	}
	for _, a := range achados {
		fmt.Fprintf(&b, "- %s:%d %s %s [%s]\n  %s\n", a.Arquivo, a.Linha, a.CWE, a.Titulo, a.Regra, a.Trecho)
	}
	relatorio := b.String()
	if *o.semModelo || len(achados) == 0 {
		fmt.Print(relatorio)
		return nil
	}
	// Contexto CWE do índice para a revisão.
	idx, err := abrirIndice(*o.dados)
	contexto := relatorio
	if err == nil {
		cwes := map[string]bool{}
		var termos []string
		for _, a := range achados {
			if !cwes[a.CWE] {
				cwes[a.CWE] = true
				termos = append(termos, a.CWE)
			}
		}
		if resultados, err := busca.Buscar(idx, strings.Join(termos, " "), 6, o.configEmbedding()); err == nil {
			contexto += "\nReferências do índice:\n"
			for _, r := range resultados {
				contexto += fmt.Sprintf("- [%s] %s: %s\n", r.Fonte, r.Titulo, truncar(r.Texto, 300))
			}
		}
	}
	resposta, err := o.config().Conversar(sistemaEspecialista,
		"Revise estes achados heurísticos: para cada um, diga se parece real ou falso positivo, o risco e a correção. Não invente achado novo.\n\n"+contexto)
	if err != nil {
		fmt.Print(relatorio)
		return fmt.Errorf("modelo local indisponível (relatório das regras acima): %w", err)
	}
	fmt.Print(relatorio)
	fmt.Println("\nRevisão do modelo local:")
	fmt.Println(resposta)
	return nil
}

func cmdAlertas(args []string) error {
	fs := flag.NewFlagSet("alertas", flag.ContinueOnError)
	dados := fs.String("dados", "", "diretório do índice")
	flags, pos := separarFlags(args, "dados")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	dir := "."
	if len(pos) > 0 {
		dir = pos[0]
	}
	idx, err := abrirIndice(*dados)
	if err != nil {
		return err
	}
	alertas, nota, err := scan.Alertas(idx, dir)
	if err != nil {
		return err
	}
	if nota != "" {
		fmt.Println(nota)
	}
	for _, a := range alertas {
		linha := fmt.Sprintf("[%s] %s %s -> %s (%s %s na última coleta)", a.Ecossistema, a.Pacote, a.Versao, a.ID, a.Mudanca.Fonte, a.Mudanca.Tipo)
		if a.KEV {
			linha += " (KEV: explorado de verdade)"
		}
		if a.EPSS > 0 {
			linha += fmt.Sprintf(" (EPSS %.2f)", a.EPSS)
		}
		fmt.Println(linha)
		if a.Resumo != "" {
			fmt.Println("  ", a.Resumo)
		}
	}
	return nil
}

func cmdCVE(args []string) error {
	fs := flag.NewFlagSet("cve", flag.ContinueOnError)
	dados := fs.String("dados", "", "diretório do índice")
	flags, pos := separarFlags(args, "dados")
	if err := fs.Parse(flags); err != nil {
		return err
	}
	if len(pos) == 0 {
		return fmt.Errorf("informe o CVE: vulnscan cve CVE-2024-12345")
	}
	idx, err := abrirIndice(*dados)
	if err != nil {
		return err
	}
	texto, ok := coletor.FichaEnriquecida(idx, pos[0])
	fmt.Println(texto)
	if !ok {
		fmt.Println("\n(Ficha completa do NVD ainda não está no índice local; veja a orientação acima.)")
	}
	return nil
}

func truncar(s string, max int) string {
	r := []rune(strings.Join(strings.Fields(s), " "))
	if len(r) <= max {
		return string(r)
	}
	return string(r[:max]) + "…"
}
