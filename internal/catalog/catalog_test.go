package catalog

import (
	"math"
	"testing"
)

func TestCanonicalModelsTextOnlyAndMarkupPricing(t *testing.T) {
	models := CanonicalModels()
	if len(models) != 3 {
		t.Fatalf("expected exactly 3 canonical models, got %d", len(models))
	}
	want := []struct {
		id     string
		inUSD  float64
		outUSD float64
		cache  float64
	}{
		{"adverserial/cyberglm", 2.10, 6.60, 0.39},
		{"adverserial/cyberkimi", 3.00, 15.00, 0.30},
		{"adverserial/cyberseek", 0.45, 1.80, 0.015},
	}
	for i, w := range want {
		m := models[i]
		if m.ID != w.id {
			t.Errorf("model[%d] id=%s want=%s", i, m.ID, w.id)
		}
		if len(m.InputModalities) != 1 || m.InputModalities[0] != "text" || len(m.OutputModalities) != 1 || m.OutputModalities[0] != "text" {
			t.Errorf("model %s must be text-only, got in=%v out=%v", m.ID, m.InputModalities, m.OutputModalities)
		}
		if math.Abs(m.Pricing.InputPer1MUSD-w.inUSD) > 1e-9 || math.Abs(m.Pricing.OutputPer1MUSD-w.outUSD) > 1e-9 || math.Abs(m.Pricing.CacheReadPer1MUSD-w.cache) > 1e-9 {
			t.Errorf("model %s unexpected pricing: %+v", m.ID, m.Pricing)
		}
	}
	cost := EstimateCostUSD("adverserial/cyberglm", 1_000_000, 1_000_000, 0)
	if math.Abs(cost-8.70) > 1e-9 {
		t.Errorf("expected $8.70 for 1M in + 1M out on CyberGLM, got %f", cost)
	}
	if _, err := ResolveModel("lordx64/cyberkimi"); err == nil {
		t.Error("expected legacy model lordx64/cyberkimi to be rejected")
	}
	if m, err := ResolveModel("claude-opus-4-6"); err != nil || m.ID != "adverserial/cyberkimi" {
		t.Errorf("expected claude-opus alias -> cyberkimi, got %v %v", m.ID, err)
	}
	if m, err := ResolveModel("claude-sonnet-4-6"); err != nil || m.ID != "adverserial/cyberglm" {
		t.Errorf("expected claude-sonnet alias -> cyberglm, got %v %v", m.ID, err)
	}
}
