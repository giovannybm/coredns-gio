package dnsaudit

import (
	"context"
	"testing"
	"time"
)

func TestDailyScheduleInBogota(t *testing.T) {
	s, err := parseDaily("03:30", "America/Bogota")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ now, want string }{
		{"2026-01-12T08:29:59Z", "2026-01-12T08:30:00Z"},
		{"2026-01-12T08:30:00Z", "2026-01-13T08:30:00Z"},
		{"2026-01-12T08:30:01Z", "2026-01-13T08:30:00Z"},
	} {
		now, err := time.Parse(time.RFC3339, tc.now)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.next(now).UTC().Format(time.RFC3339); got != tc.want {
			t.Errorf("next(%s) = %s; want %s", tc.now, got, tc.want)
		}
	}
}

func TestDailyScheduleSkipsMissingClockTime(t *testing.T) {
	s, err := parseDaily("02:30", "America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.March, 8, 0, 0, 0, 0, s.zone)
	want := time.Date(2026, time.March, 9, 2, 30, 0, 0, s.zone)
	if got := s.next(now); !got.Equal(want) {
		t.Errorf("next(%v) = %v; want %v", now, got, want)
	}
}

func TestDailyScheduleRejectsInvalidConfiguration(t *testing.T) {
	for _, tc := range []struct{ at, zone string }{
		{"3:30", "UTC"}, {"24:00", "UTC"}, {"09:60", "UTC"}, {"03:30", "Bogota"},
	} {
		if _, err := parseDaily(tc.at, tc.zone); err == nil {
			t.Errorf("accepted %q in zone %q", tc.at, tc.zone)
		}
	}
	if s, err := parseDaily("off", "UTC"); err != nil || s != nil {
		t.Fatalf("off: schedule=%v error=%v", s, err)
	}
}

func TestDailyScheduleChecksAtStartupAndStops(t *testing.T) {
	s, err := parseDaily("03:30", "UTC")
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	var checks int
	s.run(ctx, func() { checks++; stop() })
	if checks != 1 {
		t.Fatalf("startup checks = %d; want 1", checks)
	}
}
