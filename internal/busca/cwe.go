package busca

// Catálogo CWE embutido: IDs e nomes são referência factual ao catálogo
// CWE da MITRE (cwe.mitre.org); as descrições curtas abaixo foram
// escritas para este projeto, não copiadas da MITRE. Serve para a busca
// responder "que tipo de falha é essa?" mesmo sem coleta do NVD, e para
// cruzar os CWEs citados nas fichas de CVE com uma explicação em pt-BR.
type entradaCWE struct {
	id        string
	nome      string
	descricao string
}

var catalogoCWE = []entradaCWE{
	{"CWE-79", "Cross-site Scripting (XSS)",
		"Entrada do usuário é refletida ou gravada e depois exibida numa página sem neutralização, permitindo injetar script no navegador de outra pessoa."},
	{"CWE-89", "SQL Injection",
		"Entrada do usuário é concatenada numa consulta SQL sem parametrização, permitindo alterar a consulta e ler ou modificar dados do banco."},
	{"CWE-78", "OS Command Injection",
		"Entrada do usuário chega a um comando do sistema operacional sem neutralização, permitindo executar comandos arbitrários no servidor."},
	{"CWE-22", "Path Traversal",
		"Um caminho de arquivo montado com entrada do usuário aceita sequências como ../ e escapa do diretório pretendido, expondo arquivos fora dele."},
	{"CWE-352", "Cross-Site Request Forgery (CSRF)",
		"O site aceita uma requisição forjada vinda de outra origem usando a sessão da vítima, executando uma ação que ela não pediu."},
	{"CWE-434", "Upload irrestrito de arquivo perigoso",
		"Upload sem validar tipo e destino permite enviar arquivo executável (ex.: webshell) e rodar código no servidor."},
	{"CWE-502", "Desserialização de dados não confiáveis",
		"Dados serializados controlados pelo atacante são desserializados sem verificação, o que pode levar a execução de código ou adulteração de objetos."},
	{"CWE-798", "Credencial hardcoded",
		"Senha, chave ou token embutido no código-fonte: quem lê o código (ou o binário) obtém a credencial, e trocá-la exige nova versão."},
	{"CWE-327", "Algoritmo criptográfico quebrado ou arriscado",
		"Uso de criptografia fraca ou obsoleta (ex.: MD5/SHA1 para senha, DES, ECB) que não protege os dados contra um atacante com recursos modestos."},
	{"CWE-611", "XML External Entity (XXE)",
		"O parser XML resolve entidades externas definidas no documento, permitindo ler arquivos locais ou fazer requisições a partir do servidor."},
	{"CWE-918", "Server-Side Request Forgery (SSRF)",
		"O servidor faz requisição para uma URL controlada pelo usuário sem validar o destino, alcançando serviços internos que não deveriam ser expostos."},
	{"CWE-287", "Autenticação imprópria",
		"O sistema não comprova de fato a identidade de quem acessa, ou aceita prova forjada/reutilizável, permitindo se passar por outro usuário."},
	{"CWE-862", "Autorização ausente",
		"Uma função sensível não verifica se o usuário tem permissão para executá-la; basta estar autenticado (ou nem isso) para usá-la."},
	{"CWE-863", "Autorização incorreta",
		"A verificação de permissão existe, mas está errada ou incompleta, liberando acesso a recursos de outros usuários ou perfis."},
	{"CWE-200", "Exposição de informação sensível",
		"Dados sensíveis (de usuários, do sistema ou de erro interno) são expostos a quem não deveria vê-los, em resposta, log ou mensagem de erro."},
	{"CWE-20", "Validação de entrada imprópria",
		"Entrada não é validada quanto a tipo, tamanho, formato ou faixa antes do uso, abrindo caminho para várias outras falhas."},
	{"CWE-400", "Consumo de recursos sem controle (DoS)",
		"Uma entrada ou operação faz o sistema consumir CPU, memória, disco ou conexões sem limite, derrubando ou degradando o serviço."},
	{"CWE-119", "Restrição imprópria de operações de memória (buffer)",
		"Leitura ou escrita fora dos limites de um buffer corrompe memória; em linguagens nativas isso costuma virar execução de código."},
	{"CWE-476", "Dereferência de ponteiro nulo",
		"Um ponteiro ou referência nula é usado sem checagem, derrubando o processo; em serviços expostos vira negação de serviço."},
	{"CWE-770", "Alocação de recursos sem limite ou throttling",
		"O sistema aloca memória, conexões ou tarefas na quantidade que o atacante pedir, sem teto nem fila, até esgotar o recurso."},
	{"CWE-639", "IDOR — referência direta a objeto sem autorização",
		"Trocar o ID na URL ou no parâmetro dá acesso ao registro de outra pessoa porque o servidor não confere se aquele objeto pertence a quem pede."},
}
