package usage

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
)

type Record struct {
	ID              string         `json:"id"`
	Timestamp       string         `json:"timestamp"`
	Model           string         `json:"model"`
	ModelName       string         `json:"model_name"`
	Surface         string         `json:"surface"`
	Agent           string         `json:"agent,omitempty"`
	InputTokens     int            `json:"input_tokens"`
	OutputTokens    int            `json:"output_tokens"`
	CacheReadTokens int            `json:"cache_read_tokens"`
	CostUSD         float64        `json:"cost_usd"`
	LatencyMS       int64          `json:"latency_ms"`
	ReceiptVerified bool           `json:"receipt_verified"`
	Receipt         string         `json:"receipt,omitempty"`
	ReceiptClaims   map[string]any `json:"receipt_claims,omitempty"`
	RequestNonce    string         `json:"request_nonce,omitempty"`
	TLSSPKISHA256   string         `json:"tls_spki_sha256,omitempty"`
	ComposeHash     string         `json:"compose_hash,omitempty"`
	Status          string         `json:"status"` // "ok" or "error"
	Error           string         `json:"error,omitempty"`
}

type ModelTotals struct {
	Model        string  `json:"model"`
	ModelName    string  `json:"model_name"`
	Requests     int     `json:"requests"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

type Summary struct {
	TotalRequests     int           `json:"total_requests"`
	VerifiedReceipts  int           `json:"verified_receipts"`
	TotalInputTokens  int           `json:"total_input_tokens"`
	TotalOutputTokens int           `json:"total_output_tokens"`
	TotalCostUSD      float64       `json:"total_cost_usd"`
	ByModel           []ModelTotals `json:"by_model"`
	Records           []Record      `json:"records"`
}

type Ledger struct {
	mu      sync.RWMutex
	path    string
	records []Record
}

func Open(dir string) (*Ledger, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	l := &Ledger{
		path: filepath.Join(dir, "usage.jsonl"),
	}
	l.load()
	return l, nil
}

func (l *Ledger) load() {
	f, err := os.Open(l.path)
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 2*1024*1024)
	var all []Record
	for sc.Scan() {
		var r Record
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.ID != "" {
			all = append(all, r)
		}
	}
	// Keep newest first in memory, cap at 500 recent records.
	if len(all) > 500 {
		all = all[len(all)-500:]
	}
	for i, j := 0, len(all)-1; i < j; i, j = i+1, j-1 {
		all[i], all[j] = all[j], all[i]
	}
	l.records = all
}

func (l *Ledger) Append(r Record) Record {
	if r.ID == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		r.ID = "req_" + hex.EncodeToString(b)
	}
	if r.Timestamp == "" {
		r.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if m, err := catalog.ResolveModel(r.Model); err == nil {
		r.Model = m.ID
		r.ModelName = m.Name
	}
	r.CostUSD = catalog.EstimateCostUSD(r.Model, r.InputTokens, r.OutputTokens, r.CacheReadTokens)

	l.mu.Lock()
	l.records = append([]Record{r}, l.records...)
	if len(l.records) > 500 {
		l.records = l.records[:500]
	}
	line, err := json.Marshal(r)
	if err == nil {
		if f, ferr := os.OpenFile(l.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); ferr == nil {
			_, _ = f.Write(append(line, '\n'))
			_ = f.Close()
		}
	}
	l.mu.Unlock()
	return r
}

func (l *Ledger) Summary(limit int) Summary {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if limit <= 0 || limit > len(l.records) {
		limit = len(l.records)
	}
	byModelMap := map[string]*ModelTotals{}
	order := []string{"adverserial/cyberglm", "adverserial/cyberkimi", "adverserial/cyberseek"}
	names := map[string]string{
		"adverserial/cyberglm":  "CyberGLM",
		"adverserial/cyberkimi": "CyberKimi",
		"adverserial/cyberseek": "CyberSeek",
	}
	for _, id := range order {
		byModelMap[id] = &ModelTotals{Model: id, ModelName: names[id]}
	}

	s := Summary{
		Records: make([]Record, limit),
	}
	copy(s.Records, l.records[:limit])
	for _, r := range l.records {
		s.TotalRequests++
		if r.ReceiptVerified {
			s.VerifiedReceipts++
		}
		s.TotalInputTokens += r.InputTokens
		s.TotalOutputTokens += r.OutputTokens
		s.TotalCostUSD += r.CostUSD
		mt, ok := byModelMap[r.Model]
		if !ok {
			mt = &ModelTotals{Model: r.Model, ModelName: r.ModelName}
			byModelMap[r.Model] = mt
			order = append(order, r.Model)
		}
		mt.Requests++
		mt.InputTokens += r.InputTokens
		mt.OutputTokens += r.OutputTokens
		mt.CostUSD += r.CostUSD
	}
	for _, id := range order {
		s.ByModel = append(s.ByModel, *byModelMap[id])
	}
	return s
}

func (l *Ledger) Get(id string) (Record, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, r := range l.records {
		if r.ID == id {
			return r, true
		}
	}
	return Record{}, false
}
