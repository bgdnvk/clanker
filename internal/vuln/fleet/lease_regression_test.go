package fleet

import (
	"errors"
	"sync"
	"testing"
	"time"
)

func TestLeaseRenewalAndRestartBudget(t *testing.T) {
	st, now := newStore(t)
	ctx := t.Context()
	a, _, err := st.Enroll(ctx, "host-a", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := st.Enroll(ctx, "host-b", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.QueueScan(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	task, err := st.ClaimTask(ctx, a.ID)
	if err != nil || task == nil {
		t.Fatal(err)
	}
	*now = now.Add(29 * time.Minute)
	ping := Checkin{TaskID: task.ID, Attempt: 1, State: StateScanning, Heartbeat: true}
	if err := st.Checkin(ctx, a.ID, ping); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(2 * time.Minute)
	if _, err := st.ClaimTask(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	got, err := st.LatestTask(ctx, a.ID)
	if err != nil || got == nil || got.Status != TaskRunning {
		t.Fatalf("live lease lost: %+v %v", got, err)
	}
	if n, err := st.RequeueInterrupted(ctx, a.ID); err != nil || n != 1 {
		t.Fatalf("requeue: %d %v", n, err)
	}
	next, err := st.ClaimTask(ctx, a.ID)
	if err != nil || next == nil || next.Attempts != 2 {
		t.Fatalf("attempt count: %+v %v", next, err)
	}
	if err := st.Checkin(ctx, a.ID, ping); !errors.Is(err, ErrStaleAttempt) {
		t.Fatalf("stale heartbeat: %v", err)
	}
}

func TestConcurrentQueueCreatesOneTask(t *testing.T) {
	st, _ := newStore(t)
	a, _, err := st.Enroll(t.Context(), "host", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := st.QueueScan(t.Context(), a.ID); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	rows, err := st.Tasks(t.Context(), a.ID, 20)
	if err != nil || len(rows) != 1 {
		t.Fatalf("got %d tasks: %v", len(rows), err)
	}
}

// A queued task must remain claimable while a stale running row waits for its
// lease or requeue; ordering running before queued wedged the endpoint.
func TestQueuedTaskIsClaimedWhileStaleRunningAwaitsLease(t *testing.T) {
	st, now := newStore(t)
	ctx := t.Context()
	a, _, err := st.Enroll(ctx, "host-a", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	oldQueued, _, err := st.QueueScan(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimTask(ctx, a.ID)
	if err != nil || claimed == nil || claimed.ID != oldQueued.ID {
		t.Fatalf("claim old queue: %+v %v", claimed, err)
	}
	// Simulate a stale running row plus newly queued work (e.g. recovery/race).
	if _, err := st.db.ExecContext(ctx, `UPDATE agent_tasks SET status = ?, lease_expires_at = ? WHERE id = ?`,
		TaskRunning, now.Add(TaskLease).Format(time.RFC3339), claimed.ID); err != nil {
		t.Fatal(err)
	}
	// Insert a queued task directly because QueueScan intentionally de-dupes while running.
	if _, err := st.db.ExecContext(ctx, `INSERT INTO agent_tasks
		(id, agent_id, kind, status, requested_at) VALUES (?,?,?,?,?)`,
		"TASK-NEW-QUEUED", a.ID, TaskScan, TaskQueued, now.Add(time.Second).Format(time.RFC3339)); err != nil {
		t.Fatal(err)
	}
	next, err := st.ClaimTask(ctx, a.ID)
	if err != nil || next == nil || next.ID != "TASK-NEW-QUEUED" {
		t.Fatalf("queued task was hidden behind stale running row: %+v %v", next, err)
	}
}
