package node

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func findHealthCheck(t *testing.T, r *HealthReport, name string) Check {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("check %q missing from health report: %+v", name, r.Checks)
	return Check{}
}

func healthInputsAt(t *testing.T, now time.Time, snap *Snapshot) healthInputs {
	t.Helper()
	return healthInputs{
		cfg:    ObsConfig{}.Defaults(),
		now:    now,
		uptime: time.Minute,
		snap:   snap,
	}
}

func TestEvaluateHealthStoreReadable(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		name       string
		mutate     func(s *Snapshot)
		wantOK     bool
		wantDetail []string
	}{
		{
			name:       "no store read errors",
			wantOK:     true,
			wantDetail: []string{"0 store read errors since the last sample (0 since start)"},
		},
		{
			name:       "older errors with none since the last sample still pass",
			mutate:     func(s *Snapshot) { s.StoreReadErrors = 7 },
			wantOK:     true,
			wantDetail: []string{"0 store read errors since the last sample (7 since start)"},
		},
		{
			name:       "new errors since the last sample fail store_readable",
			mutate:     func(s *Snapshot) { s.StoreReadErrors, s.StoreReadErrorsDelta = 9, 2 },
			wantOK:     false,
			wantDetail: []string{"2 store read error(s) since the last sample", "9 since start"},
		},
		{
			name:       "sampler panic detail wins",
			mutate:     func(s *Snapshot) { s.Error = "sampler panic: boom" },
			wantOK:     false,
			wantDetail: []string{"sampler panic: boom"},
		},
		{
			name: "sampler panic detail wins even with new read errors",
			mutate: func(s *Snapshot) {
				s.Error = "sampler panic: boom"
				s.StoreReadErrorsDelta = 3
			},
			wantOK:     false,
			wantDetail: []string{"sampler panic: boom"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			snap := &Snapshot{At: now}
			if tc.mutate != nil {
				tc.mutate(snap)
			}
			r := evaluateHealth(healthInputsAt(t, now, snap))
			c := findHealthCheck(t, r, "store_readable")
			if c.OK != tc.wantOK {
				t.Fatalf("store_readable.OK = %v, want %v (detail %q)", c.OK, tc.wantOK, c.Detail)
			}
			if r.OK != tc.wantOK {
				t.Fatalf("health report OK = %v, want %v", r.OK, tc.wantOK)
			}
			for _, want := range tc.wantDetail {
				if !strings.Contains(c.Detail, want) {
					t.Fatalf("store_readable detail = %q, want it to contain %q", c.Detail, want)
				}
			}
		})
	}
}

func TestEvaluateHealthStoreReadableMissingSample(t *testing.T) {
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	r := evaluateHealth(healthInputsAt(t, now, nil))
	c := findHealthCheck(t, r, "store_readable")
	if c.OK {
		t.Fatalf("store_readable.OK = true with no sample, want false")
	}
	if c.Detail != "no sample to read" {
		t.Fatalf("store_readable detail = %q, want %q", c.Detail, "no sample to read")
	}
}

func TestStoreReadErrorDelta(t *testing.T) {
	cases := []struct {
		prev, cur, want uint64
	}{
		{0, 0, 0},
		{0, 3, 3},
		{5, 5, 0},
		{7, 9, 2},
		{9, 4, 0}, // counter went backwards (fresh process): never report a negative delta
	}
	for _, tc := range cases {
		if got := storeReadErrorDelta(tc.prev, tc.cur); got != tc.want {
			t.Errorf("storeReadErrorDelta(%d, %d) = %d, want %d", tc.prev, tc.cur, got, tc.want)
		}
	}
}

func TestSnapshotStoreReadErrorsJSON(t *testing.T) {
	b, err := json.Marshal(Snapshot{StoreReadErrors: 4, StoreReadErrorsDelta: 1})
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal snapshot: %v", err)
	}
	if got := m["store_read_errors"]; got != float64(4) {
		t.Fatalf("store_read_errors = %v, want 4", got)
	}
	if got := m["store_read_errors_since_last_sample"]; got != float64(1) {
		t.Fatalf("store_read_errors_since_last_sample = %v, want 1", got)
	}
}
