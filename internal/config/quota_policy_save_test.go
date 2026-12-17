package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestQuotaPolicySurvivesConfigurationSave(t *testing.T) {
	for name, raw := range map[string]string{
		"legacy": "port: 8317\nrequire-codex-quota-policy: true\n",
		"mixed":  "config-version: 8\nserver: {port: 8317}\nrequire-codex-quota-policy: true\n",
		"v8":     "config-version: 8\nserver: {port: 8317}\nrouting: {require-codex-quota-policy: true}\n",
	} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(file, []byte(raw), 0600); err != nil {
				t.Fatal(err)
			}
			for save := 0; save < 3; save++ {
				cfg, err := LoadConfig(file)
				if err != nil {
					t.Fatal(err)
				}
				if !cfg.RequireCodexQuotaPolicy {
					t.Fatalf("mandatory quota guard lost after %d saves", save)
				}
				cfg.Port++
				if err = SaveConfigPreserveComments(file, cfg, false); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
