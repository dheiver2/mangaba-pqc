package inventory

import (
	"crypto/rand"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// JSON returns summary + findings.
func JSON(fs []Finding) ([]byte, error) {
	return json.MarshalIndent(map[string]any{"summary": Summarize(fs), "findings": fs}, "", "  ")
}

// Markdown renders a human report.
func Markdown(fs []Finding) string {
	s := Summarize(fs)
	var b strings.Builder
	fmt.Fprintf(&b, "# Quantum-risk crypto inventory\n\n- Findings: **%d** in %d file(s)\n- By risk: critical %d, high %d, medium %d, post-quantum %d\n- PQ readiness: %.0f%%\n\n",
		s.Total, s.FilesAffected, s.ByRisk[Critical], s.ByRisk[High], s.ByRisk[Medium], s.ByRisk[Info], 100*s.PQReadiness)
	b.WriteString("| Risk | Location | Source | Algorithm | Recommendation |\n|---|---|---|---|---|\n")
	for _, f := range fs {
		fmt.Fprintf(&b, "| %s | `%s:%d` | %s | %s | %s |\n", f.Risk, f.File, f.Line, f.Source, f.Algorithm, f.Recommendation)
	}
	return b.String()
}

func uuid() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

var nistLevel = map[string]int{Info: 3}

// CBOM renders a CycloneDX 1.6 Cryptography Bill of Materials: one
// cryptographic-asset component per algorithm, occurrences as evidence.
func CBOM(fs []Finding, toolVersion string) ([]byte, error) {
	type occ struct {
		Location          string `json:"location"`
		Line              int    `json:"line,omitempty"`
		AdditionalContext string `json:"additionalContext,omitempty"`
	}
	groups := map[string][]Finding{}
	for _, f := range fs {
		groups[f.Algorithm+"|"+f.Primitive] = append(groups[f.Algorithm+"|"+f.Primitive], f)
	}
	keys := make([]string, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var comps []map[string]any
	for i, k := range keys {
		g := groups[k]
		var occs []occ
		for _, f := range g {
			occs = append(occs, occ{f.File, f.Line, f.Risk + ": " + f.Recommendation})
		}
		comps = append(comps, map[string]any{
			"type":    "cryptographic-asset",
			"bom-ref": fmt.Sprintf("crypto-%d", i+1),
			"name":    g[0].Algorithm,
			"cryptoProperties": map[string]any{
				"assetType": "algorithm",
				"algorithmProperties": map[string]any{
					"primitive":                g[0].Primitive,
					"nistQuantumSecurityLevel": nistLevel[g[0].Risk],
				},
			},
			"evidence": map[string]any{"occurrences": occs},
			"properties": []map[string]string{
				{"name": "mangaba-pqc:risk", "value": g[0].Risk},
				{"name": "mangaba-pqc:source", "value": g[0].Source},
			},
		})
	}
	return json.MarshalIndent(map[string]any{
		"bomFormat":    "CycloneDX",
		"specVersion":  "1.6",
		"serialNumber": "urn:uuid:" + uuid(),
		"version":      1,
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools": map[string]any{"components": []map[string]string{
				{"type": "application", "name": "mpqc", "version": toolVersion, "supplier": "Mangaba AI"}}},
		},
		"components": comps,
	}, "", "  ")
}

// SARIF renders SARIF 2.1.0 for GitHub code scanning and other CI tools.
func SARIF(fs []Finding, toolVersion string) ([]byte, error) {
	level := map[string]string{Critical: "error", High: "error", Medium: "warning", Info: "note"}
	seen := map[string]bool{}
	var rules []map[string]any
	var results []map[string]any
	for _, f := range fs {
		if !seen[f.Rule] {
			seen[f.Rule] = true
			rules = append(rules, map[string]any{"id": f.Rule, "name": f.Rule,
				"shortDescription": map[string]string{"text": f.Algorithm},
				"help":             map[string]string{"text": f.Recommendation}})
		}
		results = append(results, map[string]any{
			"ruleId":  f.Rule,
			"level":   level[f.Risk],
			"message": map[string]string{"text": fmt.Sprintf("[%s] %s: %s", f.Risk, f.Algorithm, f.Recommendation)},
			"locations": []map[string]any{{"physicalLocation": map[string]any{
				"artifactLocation": map[string]string{"uri": f.File},
				"region":           map[string]int{"startLine": max(1, f.Line)},
			}}},
		})
	}
	return json.MarshalIndent(map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{{
			"tool":    map[string]any{"driver": map[string]any{"name": "mpqc", "version": toolVersion, "informationUri": "https://mangaba.ia.br", "rules": rules}},
			"results": results,
		}},
	}, "", "  ")
}
