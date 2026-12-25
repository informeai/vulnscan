package analise

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func escrever(t *testing.T, dir, nome, conteudo string) {
	t.Helper()
	caminho := filepath.Join(dir, nome)
	if err := os.MkdirAll(filepath.Dir(caminho), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caminho, []byte(conteudo), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAnalisarCodigoVulneravel(t *testing.T) {
	dir := t.TempDir()
	// Linha 4: SQLi por Sprintf; linha 5: segredo hardcoded.
	escrever(t, dir, "main.go", `package main

func buscar(db DB, id string) {
	rows, _ := db.Query(fmt.Sprintf("SELECT nome FROM usuarios WHERE id = %s", id))
	password := "supersecreta123"
	_ = rows
	_ = password
}
`)
	escrever(t, dir, "app.py", `import pickle

def carregar(dados):
    return pickle.loads(dados)
`)
	escrever(t, dir, "app.js", `function mostrar(el, nome) {
  el.innerHTML = "<b>" + nome + "</b>";
}
`)

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	esperados := map[string]bool{
		"main.go:4:CWE-89":  false,
		"main.go:5:CWE-798": false,
		"app.py:4:CWE-502":  false,
		"app.js:2:CWE-79":   false,
	}
	for _, a := range achados {
		chave := a.Arquivo + ":" + itoa(a.Linha) + ":" + a.CWE
		if _, ok := esperados[chave]; ok {
			esperados[chave] = true
		} else {
			t.Errorf("achado inesperado: %+v", a)
		}
		if a.Titulo == "" || a.Trecho == "" || a.Regra == "" {
			t.Errorf("achado incompleto: %+v", a)
		}
	}
	for chave, achou := range esperados {
		if !achou {
			t.Errorf("não detectou %s; achados: %+v", chave, achados)
		}
	}
	// Ordenado por arquivo/linha.
	for i := 1; i < len(achados); i++ {
		antes, atual := achados[i-1], achados[i]
		if antes.Arquivo > atual.Arquivo ||
			(antes.Arquivo == atual.Arquivo && antes.Linha > atual.Linha) {
			t.Errorf("fora de ordem: %+v antes de %+v", antes, atual)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var digitos []byte
	for n > 0 {
		digitos = append([]byte{byte('0' + n%10)}, digitos...)
		n /= 10
	}
	return string(digitos)
}

func TestAnalisarCodigoLimpo(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "main.go", `package main

import "os"

func buscar(db DB, id string) {
	rows, _ := db.Query("SELECT nome FROM usuarios WHERE id = ?", id)
	password := os.Getenv("DB_PASSWORD")
	apiKey := os.Getenv("API_KEY")
	_ = rows
	_ = password
	_ = apiKey
}
`)
	escrever(t, dir, "app.js", `function mostrar(el, nome) {
  el.textContent = nome;
  el.innerHTML = "<b>fixo</b>";
  el.innerHTML = DOMPurify.sanitize(nome);
  const token = process.env.API_TOKEN;
  return fetch(`+"`${API_URL}/usuarios`"+`);
}
`)
	escrever(t, dir, "app.py", `import os
import subprocess
import yaml

def carregar(texto):
    senha = os.environ["DB_PASSWORD"]
    dados = yaml.safe_load(texto)
    subprocess.run(["ls", "-la"], check=True)
    return senha, dados
`)
	escrever(t, dir, "config.go", `package main

const passwordPlaceholder = "example-password"
const apiKeyEnv = "API_KEY"
`)
	escrever(t, dir, "consulta.py", `def buscar(cursor, id):
    cursor.execute("SELECT nome FROM usuarios WHERE id = %s", (id,))
`)
	escrever(t, dir, "consulta.php", `<?php
$stmt = $pdo->prepare("SELECT nome FROM usuarios WHERE id = ?");
echo htmlspecialchars($_GET["nome"]);
`)
	escrever(t, dir, "Consulta.java", `class Consulta {
  void m(Connection conn) throws Exception {
    PreparedStatement ps = conn.prepareStatement("SELECT nome FROM usuarios WHERE id = ?");
  }
}
`)

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 0 {
		t.Errorf("código limpo não deveria gerar achados: %+v", achados)
	}
}

func TestAnalisarIgnoraNodeModulesEVendor(t *testing.T) {
	dir := t.TempDir()
	vulneravel := "el.innerHTML = nome;\n"
	escrever(t, dir, "node_modules/lib/index.js", vulneravel)
	escrever(t, dir, "vendor/pacote/main.go", "package pacote\n\nconst password = \"supersecreta123\"\n")
	escrever(t, dir, ".git/hooks/x.js", vulneravel)
	escrever(t, dir, "dist/bundle.js", vulneravel)
	escrever(t, dir, "src/ok.js", "el.textContent = nome;\n")

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 0 {
		t.Errorf("diretórios ignorados geraram achados: %+v", achados)
	}
}

func TestAnalisarComentariosNaoDisparam(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "main.go", `package main

// password := "supersecreta123"
/* db.Query("SELECT nome FROM usuarios WHERE id = " + id) */
func ok() {}
`)
	escrever(t, dir, "app.py", `# pickle.loads(dados)
# password = "supersecreta123"
x = 1
`)

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 0 {
		t.Errorf("comentário gerou achado: %+v", achados)
	}
}

func TestAnalisarOutrasRegras(t *testing.T) {
	dir := t.TempDir()
	escrever(t, dir, "a.py", `import os
import subprocess

def rodar(cmd, request):
    os.system("ls " + cmd)
    subprocess.run(cmd, shell=True)
    return requests.get(f"https://interno.exemplo/{request.args['caminho']}")
`)
	escrever(t, dir, "b.php", `<?php
echo $_GET["nome"];
$dados = unserialize($_POST["dados"]);
include $_GET["pagina"];
`)
	escrever(t, dir, "C.java", `class C {
  void m(String nome, String senha) throws Exception {
    Runtime.getRuntime().exec("ls " + nome);
    ObjectInputStream in = new ObjectInputStream(System.in);
    MessageDigest md = MessageDigest.getInstance("MD5");
    md.update(senha.getBytes());
  }
}
`)
	escrever(t, dir, "d.js", `const token = Math.random().toString(36);
const hash = crypto.createHash('md5').update(password).digest('hex');
fetch("https://interno.exemplo/" + req.query.caminho);
`)

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	cwes := map[string]bool{}
	for _, a := range achados {
		cwes[a.CWE] = true
	}
	for _, esperado := range []string{"CWE-78", "CWE-918", "CWE-79", "CWE-502", "CWE-22", "CWE-327"} {
		if !cwes[esperado] {
			t.Errorf("não detectou %s; achados: %+v", esperado, achados)
		}
	}
}

func TestAnalisarArquivoGrandeIgnorado(t *testing.T) {
	dir := t.TempDir()
	grande := strings.Repeat("// preenchimento\n", 40000) + "const password = \"supersecreta123\"\n"
	escrever(t, dir, "grande.go", "package main\n"+grande)

	achados, err := Analisar(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(achados) != 0 {
		t.Errorf("arquivo acima de 512KB deveria ser ignorado: %+v", achados)
	}
}

func TestAnalisarDiretorioInexistente(t *testing.T) {
	if _, err := Analisar(filepath.Join(t.TempDir(), "nao-existe")); err == nil {
		t.Error("diretório inexistente deveria dar erro")
	}
}
