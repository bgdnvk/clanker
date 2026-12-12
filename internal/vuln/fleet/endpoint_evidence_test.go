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
	if err := st.CompleteTaskAttempt(ctx, agent.ID, task.ID, 1, TaskDone, "late", "SCAN-LATE"); !errors.Is(err, ErrStaleAttempt) {
		t.Fatalf("late outcome from attempt 1 = %v, want ErrStaleAttempt", err)
	}
	if err := st.CompleteTaskAttempt(ctx, agent.ID, task.ID, 2, TaskFailed, "current attempt", ""); err != nil {
		t.Fatalf("outcome from the running attempt: %v", err)
	}
}
