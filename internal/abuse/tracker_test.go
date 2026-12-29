package abuse

import (
	"fmt"
	"testing"
	"time"
)

func TestStrikeAndBan(t *testing.T) {
	tr := &Tracker{strikes: map[string][]int64{}, banned: map[string]int64{}}
	now := time.Now()
	if tripped, _ := tr.Strike("1.2.3.4", now, 60, 3, 300); tripped {
		t.Fatal("banned before threshold")
	}
	if tripped, _ := tr.Strike("1.2.3.4", now.Add(time.Second), 60, 3, 300); tripped {
		t.Fatal("banned before threshold")
	}
	tripped, until := tr.Strike("1.2.3.4", now.Add(2*time.Second), 60, 3, 300)
	if !tripped || until.Before(now) {
		t.Fatalf("tripped=%v until=%v, want ban", tripped, until)
	}
	if banned, _ := tr.Banned("1.2.3.4", now.Add(3*time.Second)); !banned {
		t.Error("IP not banned")
	}
	if snap := tr.Snapshot(now.Add(3 * time.Second)); len(snap) != 1 {
		t.Errorf("snapshot = %v, want 1", snap)
	}
	if banned, _ := tr.Banned("1.2.3.4", now.Add(10*time.Minute)); banned {
		t.Error("ban did not expire")
	}
}

func TestTrackerCapacityAndStrikeCap(t *testing.T) {
	tr := &Tracker{strikes: map[string][]int64{}, banned: map[string]int64{}}
	now := time.Now()
	for i := 0; i < maxTrackerEntries+10; i++ {
		tr.Strike(fmt.Sprintf("10.0.%d.%d", i/256, i%256), now.Add(time.Duration(i)*time.Millisecond), 60, 100, 300)
	}
	if n := len(tr.strikes) + len(tr.banned); n > maxTrackerEntries {
		t.Errorf("tracker entries = %d, want <= %d", n, maxTrackerEntries)
	}
	// Per-IP strike list is capped.
	tr2 := &Tracker{strikes: map[string][]int64{}, banned: map[string]int64{}}
	for i := 0; i < maxStrikesPerIP+50; i++ {
		tr2.Strike("9.9.9.9", now.Add(time.Duration(i)*time.Millisecond), 3600, 100000, 300)
	}
	if n := len(tr2.strikes["9.9.9.9"]); n > maxStrikesPerIP {
		t.Errorf("strikes per IP = %d, want <= %d", n, maxStrikesPerIP)
	}
	// Lowering the configured capacity trims existing entries promptly.
	tr3 := &Tracker{strikes: map[string][]int64{}, banned: map[string]int64{}}
	for i := 0; i < 100; i++ {
		tr3.StrikeWithLimits(fmt.Sprintf("10.9.0.%d", i), now.Add(time.Duration(i)*time.Millisecond), 60, 100, 300, 100, 100)
	}
	tr3.StrikeWithLimits("10.9.1.1", now.Add(time.Second), 60, 100, 300, 10, 100)
	if n := len(tr3.strikes) + len(tr3.banned); n > 10 {
		t.Errorf("lowered capacity entries = %d, want <= 10", n)
	}
}
