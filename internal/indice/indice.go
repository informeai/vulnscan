// Package indice guarda o índice local de vulnerabilidades em arquivos
// próprios (JSON/gob) com escrita atômica — sem SQLite, sem cgo, para o
// binário continuar único e leve.
package indice

import (
	"bytes"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/informeai/vulnscan/internal/versao"
)

// Diff resume o que mudou numa fonte numa coleta.
type Diff struct {
	Novos       int `json:"novos"`
	Atualizados int `json:"atualizados"`
	Removidos   int `json:"removidos"`
	Inalterados int `json:"inalterados"`
}

// FonteMeta guarda o estado incremental de uma fonte.
type FonteMeta struct {
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Versao       string    `json:"versao,omitempty"` // catalogVersion do KEV, score_date do EPSS...
	Data         string    `json:"data,omitempty"`
	Contagem     int       `json:"contagem"`
	UltimaColeta time.Time `json:"ultima_coleta,omitempty"`
	UltimoDiff   Diff      `json:"ultimo_diff"`
}

// Meta é o cabeçalho do índice.
type Meta struct {
	Fontes       map[string]*FonteMeta `json:"fontes"`
	UltimaColeta time.Time             `json:"ultima_coleta,omitempty"`
}

// EntradaKEV é uma vulnerabilidade explorada conhecida (CISA KEV).
type EntradaKEV struct {
	CVE         string `json:"cveID"`
	Vendor      string `json:"vendorProject,omitempty"`
	Produto     string `json:"product,omitempty"`
	Nome        string `json:"vulnerabilityName,omitempty"`
	DataAdicion string `json:"dateAdded,omitempty"`
	Prazo       string `json:"dueDate,omitempty"`
	Ransomware  string `json:"knownRansomwareCampaignUse,omitempty"`
	Hash        string `json:"-"`
}

// ScoreEPSS é a probabilidade de exploração de um CVE.
type ScoreEPSS struct {
	EPSS       float64
	Percentile float64
}

// Afetado é um pacote afetado num registro OSV (forma enxuta).
type Afetado struct {
	Pacote      string
	Ecossistema string
	Faixas      []versao.Faixa
	Versoes     []string
}

// RegistroOSV é um registro OSV enxuto, só o que o scan precisa.
type RegistroOSV struct {
	ID         string
	Aliases    []string
	Resumo     string
	Modificado string
	Afetados   []Afetado
	Hash       string
}

// FichaCVE é a ficha completa de um CVE vinda do NVD.
type FichaCVE struct {
	ID          string
	Descricao   string
	CVSS        float64
	CVSSVersao  string
	Severidade  string
	CWEs        []string
	Referencias []string
	Publicado   string
	Modificado  string
	Hash        string
}

// Mudanca registra um registro novo/atualizado/removido da última coleta,
// para o comando alertas cruzar o diff com as dependências do projeto.
type Mudanca struct {
	Fonte  string    `json:"fonte"` // kev, osv-<eco>, nvd
	ID     string    `json:"id"`
	Tipo   string    `json:"tipo"` // novo, atualizado, removido
	Quando time.Time `json:"quando"`
}

// Vetor é o embedding persistido de um documento do índice vetorial.
type Vetor struct {
	Hash    string
	Modelo  string
	Valores []float32
}

// Indice é o conjunto em memória + diretório de dados.
type Indice struct {
	Dir      string
	Meta     Meta
	KEV      map[string]EntradaKEV
	EPSS     map[string]ScoreEPSS
	OSV      map[string]map[string]RegistroOSV // ecossistema -> id -> registro
	NVD      map[string]FichaCVE
	Vetores  map[string]Vetor // docID -> vetor
	Mudancas []Mudanca        // diff detalhado da última coleta
}

// HashRegistro calcula o hash canônico de um registro bruto.
func HashRegistro(bruto []byte) string {
	// Normaliza JSON quando possível para o hash não depender de espaços.
	var buf bytes.Buffer
	if json.Compact(&buf, bruto) == nil {
		bruto = buf.Bytes()
	}
	soma := sha256.Sum256(bruto)
	return hex.EncodeToString(soma[:])
}

// DirPadrao devolve o diretório de dados do usuário.
func DirPadrao() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "vulnscan"), nil
}

// Abrir carrega o índice do diretório (cria a estrutura se não existir).
func Abrir(dir string) (*Indice, error) {
	idx := &Indice{
		Dir:     dir,
		KEV:     map[string]EntradaKEV{},
		EPSS:    map[string]ScoreEPSS{},
		OSV:     map[string]map[string]RegistroOSV{},
		NVD:     map[string]FichaCVE{},
		Vetores: map[string]Vetor{},
	}
	idx.Meta.Fontes = map[string]*FonteMeta{}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := lerJSON(filepath.Join(dir, "meta.json"), &idx.Meta); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if idx.Meta.Fontes == nil {
		idx.Meta.Fontes = map[string]*FonteMeta{}
	}
	// KEV em JSON (pequeno, legível); hashes recalculados na leitura.
	var kev map[string]EntradaKEV
	if err := lerJSON(filepath.Join(dir, "kev.json"), &kev); err == nil {
		idx.KEV = kev
		for id, e := range idx.KEV {
			bruto, _ := json.Marshal(e)
			e.Hash = HashRegistro(bruto)
			idx.KEV[id] = e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := lerGob(filepath.Join(dir, "epss.gob"), &idx.EPSS); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := lerGob(filepath.Join(dir, "nvd.gob"), &idx.NVD); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := lerGob(filepath.Join(dir, "vetores.gob"), &idx.Vetores); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := lerJSON(filepath.Join(dir, "mudancas.json"), &idx.Mudancas); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	arquivos, _ := filepath.Glob(filepath.Join(dir, "osv-*.gob"))
	for _, arq := range arquivos {
		nome := filepath.Base(arq)
		eco := nome[len("osv-") : len(nome)-len(".gob")]
		registros := map[string]RegistroOSV{}
		if err := lerGob(arq, &registros); err != nil {
			return nil, fmt.Errorf("ler %s: %w", arq, err)
		}
		idx.OSV[eco] = registros
	}
	return idx, nil
}

// Existe diz se já houve coleta (alguma fonte com contagem > 0).
func (idx *Indice) Existe() bool {
	for _, f := range idx.Meta.Fontes {
		if f.Contagem > 0 {
			return true
		}
	}
	return false
}

// Fonte devolve (criando se preciso) o meta de uma fonte.
func (idx *Indice) Fonte(nome string) *FonteMeta {
	f, ok := idx.Meta.Fontes[nome]
	if !ok {
		f = &FonteMeta{}
		idx.Meta.Fontes[nome] = f
	}
	return f
}

// Salvar grava tudo atomicamente (tmp + rename por arquivo).
func (idx *Indice) Salvar() error {
	if err := escreverJSON(filepath.Join(idx.Dir, "meta.json"), idx.Meta); err != nil {
		return err
	}
	if err := escreverJSON(filepath.Join(idx.Dir, "kev.json"), idx.KEV); err != nil {
		return err
	}
	if err := escreverGob(filepath.Join(idx.Dir, "epss.gob"), idx.EPSS); err != nil {
		return err
	}
	if err := escreverGob(filepath.Join(idx.Dir, "nvd.gob"), idx.NVD); err != nil {
		return err
	}
	if err := escreverGob(filepath.Join(idx.Dir, "vetores.gob"), idx.Vetores); err != nil {
		return err
	}
	if err := escreverJSON(filepath.Join(idx.Dir, "mudancas.json"), idx.Mudancas); err != nil {
		return err
	}
	for eco, registros := range idx.OSV {
		if err := escreverGob(filepath.Join(idx.Dir, "osv-"+eco+".gob"), registros); err != nil {
			return err
		}
	}
	return nil
}

// Travar impede coleta concorrente no mesmo diretório.
func (idx *Indice) Travar() (func(), error) {
	caminho := filepath.Join(idx.Dir, ".coleta.lock")
	f, err := os.OpenFile(caminho, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, fmt.Errorf("outra coleta parece estar rodando (trava em %s); se não estiver, apague esse arquivo", caminho)
	}
	fmt.Fprintf(f, "%d\n", os.Getpid())
	f.Close()
	return func() { os.Remove(caminho) }, nil
}

func escreverAtomico(caminho string, dados []byte) error {
	tmp := caminho + ".tmp"
	if err := os.WriteFile(tmp, dados, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, caminho)
}

func escreverJSON(caminho string, v any) error {
	dados, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return escreverAtomico(caminho, append(dados, '\n'))
}

func escreverGob(caminho string, v any) error {
	var buf bytes.Buffer
	if err := gob.NewEncoder(&buf).Encode(v); err != nil {
		return err
	}
	return escreverAtomico(caminho, buf.Bytes())
}

func lerJSON(caminho string, v any) error {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return err
	}
	return json.Unmarshal(dados, v)
}

func lerGob(caminho string, v any) error {
	dados, err := os.ReadFile(caminho)
	if err != nil {
		return err
	}
	return gob.NewDecoder(bytes.NewReader(dados)).Decode(v)
}
