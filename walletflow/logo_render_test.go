package walletflow

import (
	"errors"
	"testing"
	"time"
)

// TestRenderLogoReasons: which bound each hostile logo meets, and that
// the ordinary ones meet none.
func TestRenderLogoReasons(t *testing.T) {
	for name, c := range map[string]struct {
		svg  string
		want error
	}{
		"coordinates beyond the viewBox":   {hostileDashedLogo, errSVGLogoGeometry},
		"length beyond the viewBox":        {`<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="41" fill="red"/></svg>`, errSVGLogoGeometry},
		"dashes finer than the viewBox":    {`<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-dasharray="0.1"/></svg>`, errSVGLogoDashes},
		"drawn out of the viewBox":         {`<svg viewBox="0 0 10 10"><rect width="10" height="10" transform="scale(100)" fill="red"/></svg>`, errSVGLogoGeometry},
		"relative path out of the viewBox": {`<svg viewBox="0 0 10 10"><path d="M0 0l30 0l30 0l30 0" fill="none" stroke="#000"/></svg>`, errSVGLogoGeometry},
		"too much drawing":                 {zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`), errSVGLogoBudget},
		"a length at the bound":            {`<svg viewBox="0 0 10 10"><circle cx="5" cy="5" r="40" fill="red"/></svg>`, nil},
		"a dash at the bound":              {`<svg viewBox="0 0 256 256"><path d="M0 128H256" fill="none" stroke="#000" stroke-dasharray="1 0"/></svg>`, nil},
		"a dotted stroke":                  {`<svg viewBox="0 0 100 100"><path d="M0 50H100" fill="none" stroke="#000" stroke-width="4" stroke-linecap="round" stroke-dasharray="0 8"/></svg>`, nil},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := renderLogo([]byte(c.svg), logoRenderBudget)
			if !errors.Is(err, c.want) {
				t.Fatalf("renderLogo: %v, want %v", err, c.want)
			}
		})
	}
}

// TestRenderLogoBudgetIsTheCallersWait: the caller gets its answer at
// its budget, not when the rasterizer is done; and a drawing past its
// deadline stops itself at its next bounds check rather than running
// on after the caller has given up.
func TestRenderLogoBudgetIsTheCallersWait(t *testing.T) {
	svg := []byte(zigzagLogo(100, 50, 4000, `fill="none" stroke="#000" stroke-width="1" stroke-dasharray="0.4"`))
	var err error
	took := quickest(logoRenderBudget/2, func() { _, err = renderLogo(svg, 20*time.Millisecond) })
	if !errors.Is(err, errSVGLogoBudget) || took > logoRenderBudget/2 {
		t.Fatalf("renderLogo on a 20ms budget: %v after %s", err, took)
	}
	took = quickest(logoRenderBudget/2, func() { _, err = drawLogo(svg, time.Now().Add(-time.Second)) })
	if !errors.Is(err, errSVGLogoBudget) || took > logoRenderBudget/2 {
		t.Fatalf("drawLogo past its deadline: %v after %s", err, took)
	}
}
