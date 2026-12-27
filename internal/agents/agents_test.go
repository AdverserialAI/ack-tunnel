package agents

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
)

func TestConnectAndReversibleDisconnectAllHarnesses(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("USERPROFILE", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, ".config"))

	// Seed an existing Claude settings.json so we prove Disconnect restores it byte-for-byte.
	claudePath := filepath.Join(tmp, ".claude", "settings.json")
	if err := os.MkdirAll(filepath.Dir(claudePath), 0o700); err != nil {
		t.Fatal(err)
	}
	origClaude := `{"theme":"dark","customFlag":true}`
	if err := os.WriteFile(claudePath, []byte(origClaude), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(filepath.Join(tmp, "ack-tunnel-data"))
	if err != nil {
		t.Fatal(err)
	}
	models := catalog.CanonicalModels()
	allIDs := []string{"claude", "codex", "opencode", "pi", "oh-my-pi", "deepseek-harness", "hermes", "kimi", "zcode"}

	for _, id := range allIDs {
		st, err := mgr.Connect(id, "http://127.0.0.1:8787", "ackt_testtoken123", "adverserial/cyberglm", models)
		if err != nil {
			t.Fatalf("Connect(%s) failed: %v", id, err)
		}
		if !st.Connected || st.DefaultModel != "adverserial/cyberglm" {
			t.Fatalf("Connect(%s) unexpected status: %+v", id, st)
		}
		raw, err := os.ReadFile(st.ConfigPath)
		if err != nil {
			t.Fatalf("Connect(%s) did not write %s: %v", id, st.ConfigPath, err)
		}
		txt := string(raw)
		if id != "codex" {
			for _, m := range models {
				if !strings.Contains(txt, m.ID) {
					t.Errorf("Connect(%s) config missing model %s", id, m.ID)
				}
			}
		} else {
			catRaw, err := os.ReadFile(filepath.Join(filepath.Dir(st.ConfigPath), "adverserial-models.json"))
			if err != nil {
				t.Fatalf("Connect(codex) missing adverserial-models.json: %v", err)
			}
			for _, m := range models {
				if !strings.Contains(string(catRaw), m.ID) {
					t.Errorf("Codex catalog missing model %s", m.ID)
				}
			}
		}
		if id == "claude" {
			var doc map[string]any
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("Claude settings invalid JSON: %v", err)
			}
			if doc["customFlag"] != true {
				t.Errorf("Claude Connect clobbered user setting customFlag")
			}
			mp, _ := doc["modelPicker"].(map[string]any)
			if mp["replaceBuiltInOptions"] != true {
				t.Errorf("Claude Connect missing modelPicker.replaceBuiltInOptions=true")
			}
		}

		// Disconnect must restore original state cleanly.
		st2, err := mgr.Disconnect(id)
		if err != nil {
			t.Fatalf("Disconnect(%s) failed: %v", id, err)
		}
		if st2.Connected {
			t.Fatalf("Disconnect(%s) still marked connected", id)
		}
	}

	restored, err := os.ReadFile(claudePath)
	if err != nil || string(restored) != origClaude {
		t.Fatalf("Claude original settings not restored: got=%q want=%q err=%v", string(restored), origClaude, err)
	}
}
