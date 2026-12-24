package dnsaudit

import (
	"context"
	"fmt"
	"time"
	_ "time/tzdata" // The scratch image has no system timezone database.
)

type dailySchedule struct {
	hour, minute int
	zone         *time.Location
}

func parseDaily(at, zone string) (*dailySchedule, error) {
	if at == "off" {
		return nil, nil
	}
	t, err := time.Parse("15:04", at)
	if err != nil || t.Format("15:04") != at {
		return nil, fmt.Errorf("hagezi_at: expected HH:MM (24-hour clock) or off, got %q", at)
	}
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return nil, fmt.Errorf("hagezi_timezone: %w", err)
	}
	return &dailySchedule{hour: t.Hour(), minute: t.Minute(), zone: loc}, nil
}

func (s *dailySchedule) next(after time.Time) time.Time {
	local := after.In(s.zone)
	year, month, day := local.Date()
	for offset := 0; ; offset++ {
		date := time.Date(year, month, day+offset, s.hour, s.minute, 0, 0, s.zone)
		// A skipped wall-clock time (e.g. spring DST transition) has no run that day.
		if date.Hour() == s.hour && date.Minute() == s.minute && date.After(after) {
			return date
		}
	}
}

func (s *dailySchedule) run(ctx context.Context, check func()) {
	if ctx.Err() != nil {
		return
	}
	check() // Always try to load the initial list, regardless of the hour.
	for ctx.Err() == nil {
		at := s.next(time.Now())
		nextHaGeZiReload.Set(float64(at.Unix()))
		// Recheck occasionally so router clock corrections do not drift the schedule.
		for delay := time.Until(at); delay > 0; delay = time.Until(at) {
			timer := time.NewTimer(min(delay, time.Minute))
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
		if ctx.Err() == nil {
			check()
		}
	}
}
