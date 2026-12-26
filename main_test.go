// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/prometheus/common/promslog"
)

func TestReloadConfigRejectsMissingModulesOrAuths(t *testing.T) {
	logger := promslog.NewNopLogger()
	dir := t.TempDir()

	validPath := filepath.Join(dir, "valid.yml")
	validYAML := `
auths:
  public_v2:
    community: public
    version: 2
modules:
  if_mib:
    walk:
      - 1.3.6.1.2.1.2.2
`
	if err := os.WriteFile(validPath, []byte(validYAML), 0o600); err != nil {
		t.Fatal(err)
	}

	var cfg SafeConfig
	if err := cfg.ReloadConfig(logger, []string{validPath}, false); err != nil {
		t.Fatalf("expected valid config to load, got error: %v", err)
	}
	prev := cfg.C

	tests := []struct {
		name    string
		content string
		missing bool
	}{
		{name: "missing file", missing: true},
		{name: "empty file", content: ""},
		{name: "missing modules", content: "auths:\n  public_v2:\n    community: public\n    version: 2\n"},
		{name: "missing auths", content: "modules:\n  if_mib:\n    walk:\n      - 1.3.6.1.2.1.2.2\n"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(dir, tc.name+".yml")
			if !tc.missing {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := cfg.ReloadConfig(logger, []string{path}, false); err == nil {
				t.Fatalf("expected ReloadConfig error for %s, got nil", tc.name)
			}
			if cfg.C != prev {
				t.Fatalf("expected previous active config to be preserved on failed reload")
			}
		})
	}
}
