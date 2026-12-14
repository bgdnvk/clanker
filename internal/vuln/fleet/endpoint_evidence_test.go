package fleet

import (
	"context"
	"errors"
	"testing"
	"time"
)

// TestLateOutcomeFromAnObsoleteAttemptIsRefused: when a lease expires and the
// work is handed out again, the first claim's late outcome must not be
// accepted. Only the attempt that is running now may finish the task.
func TestLateOutcomeFromAnObsoleteAttemptIsRefused(t *testing.T) {
	st, now := newStore(t)
	ctx := context.Background()
	agent, _, err := st.Enroll(ctx, "web30", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	task, _, err := st.QueueScan(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	first, err := st.ClaimTask(ctx, agent.ID)
	if err != nil || first == nil || first.Attempts != 1 {
		t.Fatalf("first claim = %+v %v, want attempt 1", first, err)
	}
	*now = now.Add(TaskLease + time.Minute)
	second, err := st.ClaimTask(ctx, agent.ID)
	if err != nil || second == nil || second.ID != task.ID || second.Attempts != 2 {
		t.Fatalf("reclaim after lease = %+v %v, want the same task as attempt 2", second, err)
	}
	if err := st.CompleteTaskAttempt(ctx, agent.ID, task.ID, 0, TaskFailed, "unbound", ""); !errors.Is(err, ErrStaleAttempt) {
		t.Fatalf("zero attempt: %v", err)
	}
	if err := st.CompleteTaskAttempt(ctx, agent.ID, task.ID, 1, TaskDone, "late", "SCAN-LATE"); !errors.Is(err, ErrStaleAttempt) {
		t.Fatalf("late outcome from attempt 1 = %v, want ErrStaleAttempt", err)
	}
	if err := st.CompleteTaskAttempt(ctx, agent.ID, task.ID, 2, TaskFailed, "current attempt", ""); err != nil {
		t.Fatalf("outcome from the running attempt: %v", err)
	}
}

// TestTasksRequestedInTheSameSecondKeepTheirOrder: requested_at has one-second
// precision, so two tasks can share a timestamp. The operator must see the
// newer task, and the endpoint must receive the older one first.
func TestTasksRequestedInTheSameSecondKeepTheirOrder(t *testing.T) {
	st, now := newStore(t)
	ctx := context.Background()
	agent, token, err := st.Enroll(ctx, "web31", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	_ = token
	first, _, err := st.QueueScan(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.ClaimTask(ctx, agent.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.CompleteTaskAttempt(ctx, agent.ID, first.ID, 1, TaskDone, "scan finished", "SCAN-FIRST"); err != nil {
		t.Fatal(err)
	}
	// Same instant: the clock does not move between the two requests.
	second, _, err := st.QueueScan(ctx, agent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !second.RequestedAt.Equal(first.RequestedAt) {
		_ = now
		t.Fatalf("setup: the requests were not in the same second")
	}
	latest, err := st.LatestTask(ctx, agent.ID)
	if err != nil || latest == nil || latest.ID != second.ID {
		t.Fatalf("latest task = %+v %v, want the newer request %s", latest, err, second.ID)
	}
	claimed, err := st.ClaimTask(ctx, agent.ID)
	if err != nil || claimed == nil || claimed.ID != second.ID {
		t.Fatalf("claim = %+v %v, want %s", claimed, err, second.ID)
	}
}

// TestIdleCheckinKeepsTheFindingCount: an idle check-in carries no finding
// count (the version announcement sends none). It must not overwrite the count
// the last upload stored; a completed upload with zero findings still does.
func TestIdleCheckinKeepsTheFindingCount(t *testing.T) {
	st, _ := newStore(t)
	ctx := context.Background()
	ag, _, err := st.Enroll(ctx, "web40", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.MarkReport(ctx, ag.ID, "previous", 18); err != nil {
		t.Fatal(err)
	}
	if err := st.Checkin(ctx, ag.ID, Checkin{State: StateIdle, Phase: "idle", Percent: 100, Message: "watching for work", Version: "0.4.16"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Get(ctx, ag.ID); got.Findings != 18 {
		t.Fatalf("an idle check-in reset the finding count to %d, want 18", got.Findings)
	}
	if err := st.Checkin(ctx, ag.ID, Checkin{State: StateReporting, Phase: "upload", Percent: 99, Message: "uploading report", Findings: 0}); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Get(ctx, ag.ID); got.Findings != 18 || got.LastReport != "previous" {
		t.Fatalf("unaccepted upload changed evidence: %+v", got)
	}
	if err := st.MarkReport(ctx, ag.ID, "next", 0); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Get(ctx, ag.ID); got.Findings != 0 {
		t.Fatalf("a completed upload with no findings must record zero, got %d", got.Findings)
	}
}
