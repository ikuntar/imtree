package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestRunDoctorFreshAndMissingWebDir(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := map[string]any{
		"data_dir": dir,
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(cfgPath, b, 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	code := runDoctorTo([]string{"--config", cfgPath, "--json"}, &buf)
	if code != 0 {
		t.Fatalf("expected exit 0 on fresh dir, got %d: %s", code, buf.String())
	}

	// Missing web_dir/index.html -> FAIL (exit 1)
	cfg["web_dir"] = filepath.Join(dir, "missing-web")
	b, _ = json.Marshal(cfg)
	_ = os.WriteFile(cfgPath, b, 0o600)
	buf.Reset()
	code = runDoctorTo([]string{"--config", cfgPath, "--json"}, &buf)
	if code != 1 {
		t.Fatalf("expected exit 1 when web_dir lacks index.html, got %d: %s", code, buf.String())
	}
}
