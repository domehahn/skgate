package store

import (
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Several handles (replicas) on one data directory do not share the in-process mutex: only the file lock keeps them from over-consuming.
func TestFileStoreReplicasSerialiseOnTheFileLock(t *testing.T) {
	dir := t.TempDir()
	var replicas []*FileStore
	for i := 0; i < 4; i++ {
		s, err := NewFileStore(dir)
		if err != nil {
			t.Fatal(err)
		}
		replicas = append(replicas, s)
	}
	const rounds, goroutines, maxUses = 40, 16, 2
	for r := 0; r < rounds; r++ {
		id, run := fmt.Sprintf("a%d", r), fmt.Sprintf("run-%d", r)
		if _, _, err := replicas[0].SaveAuthorization(newAuth(id, run, maxUses, time.Now().Add(time.Hour))); err != nil {
			t.Fatal(err)
		}
		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < goroutines; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				if _, err := replicas[i%len(replicas)].ConsumeAuthorization(in(id, run, fmt.Sprintf("attempt-%d-%013d", r, i))); err == nil {
					wins.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		if wins.Load() != maxUses {
			t.Fatalf("round %d: %d consumptions won with max_uses=%d", r, wins.Load(), maxUses)
		}
	}
}
