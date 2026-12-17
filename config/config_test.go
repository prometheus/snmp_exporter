// Copyright The Prometheus Authors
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

package config

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v2"
)

func TestInvalidIndexType(t *testing.T) {
	content := `
modules:
  module1:
    metrics:
      - name: metric1
        oid: 1.2.3
        type: gauge
        help: A metric
        indexes:
          - labelname: index1
            type: DateAndTime
`
	cfg := &Config{}
	err := yaml.UnmarshalStrict([]byte(content), cfg)
	if err == nil {
		t.Fatal("Expected invalid index type to fail config parsing")
	}
	if !strings.Contains(err.Error(), `invalid index type "DateAndTime"`) {
		t.Fatalf("Unexpected error: %v", err)
	}
}

func TestWalkParamsRetriesIsolation(t *testing.T) {
	content := `
modules:
  module1:
    retries: 5
  module2: {}
`
	cfg := &Config{}
	if err := yaml.UnmarshalStrict([]byte(content), cfg); err != nil {
		t.Fatalf("Error unmarshaling content: %v", err)
	}

	m1, ok := cfg.Modules["module1"]
	if !ok || m1 == nil {
		t.Fatal("module1 missing or nil")
	}
	m2, ok := cfg.Modules["module2"]
	if !ok || m2 == nil {
		t.Fatal("module2 missing or nil")
	}

	if m1.WalkParams.Retries == nil {
		t.Fatal("module1 retries is nil")
	}
	if m2.WalkParams.Retries == nil {
		t.Fatal("module2 retries is nil")
	}

	if *m1.WalkParams.Retries != 5 {
		t.Errorf("module1 retries: expected 5, got %d", *m1.WalkParams.Retries)
	}

	// This is the core check for the fix to ensure pointers are isolated
	if m1.WalkParams.Retries == m2.WalkParams.Retries {
		t.Error("BUG: module1 and module2 share the same Retries pointer!")
	}
}

func TestScaleFromUnmarshal(t *testing.T) {
	cases := []struct {
		name    string
		content string
		wantErr string
	}{
		{
			name: "valid",
			content: `
        scale_from:
          - oid: 1.3.6.1.2.1.99.1.1.1.2
            exponent_multiplier: 3
            exponent_offset: -27
          - oid: 1.3.6.1.2.1.99.1.1.1.3
            exponent_multiplier: -1
`,
		},
		{
			name: "missing oid",
			content: `
        scale_from:
          - exponent_multiplier: 3
`,
			wantErr: "scale_from requires an oid",
		},
		{
			name: "leading dot",
			content: `
        scale_from:
          - oid: .1.3.6.1.2
`,
			wantErr: "invalid scale_from oid",
		},
		{
			name: "name instead of numeric oid",
			content: `
        scale_from:
          - oid: entPhySensorScale
`,
			wantErr: "expected a numeric OID",
		},
		{
			name: "unknown field",
			content: `
        scale_from:
          - oid: 1.3.6.1.2
            base: 2
`,
			wantErr: "field base not found",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			content := `
modules:
  module1:
    metrics:
      - name: metric1
        oid: 1.2.3
        type: gauge
        help: A metric` + c.content
			cfg := &Config{}
			err := yaml.UnmarshalStrict([]byte(content), cfg)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				sf := cfg.Modules["module1"].Metrics[0].ScaleFrom
				if len(sf) != 2 || sf[0].Oid != "1.3.6.1.2.1.99.1.1.1.2" || sf[0].ExponentOffset != -27 || sf[1].ExponentMultiplier != -1 {
					t.Fatalf("unexpected scale_from: %+v", sf)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("expected error containing %q, got %v", c.wantErr, err)
			}
		})
	}
}

func TestScaleFromMultiplier(t *testing.T) {
	cases := []struct {
		s     ScaleFrom
		value float64
		want  float64
	}{
		{ScaleFrom{ExponentMultiplier: 3, ExponentOffset: -27}, 9, 1},
		{ScaleFrom{ExponentMultiplier: 3, ExponentOffset: -27}, 8, 1e-3},
		{ScaleFrom{ExponentMultiplier: 3, ExponentOffset: -27}, 17, 1e24},
		{ScaleFrom{ExponentMultiplier: -1}, 3, 1e-3},
		{ScaleFrom{ExponentMultiplier: -1}, -2, 1e2},
		{ScaleFrom{}, 4, 1e4},
	}
	for _, c := range cases {
		got := c.s.Multiplier(c.value)
		if d := got/c.want - 1; d > 1e-9 || d < -1e-9 {
			t.Errorf("%+v.Multiplier(%v) = %v, want %v", c.s, c.value, got, c.want)
		}
	}
}
