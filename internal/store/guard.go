package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"
	"time"
)

// ErrIntegrity is returned while the store failed its integrity check: nothing is consumed from a database that is behind the anchors, behind the
// configured epoch floor, or whose log was rewritten.
var ErrIntegrity = errors.New("store integrity check failed: refusing to consume")

// Guard wraps a store with the two integrity controls of docs/STORE_INTEGRITY.md: it refuses to consume while the last integrity check failed,
// and it writes a signed anchor of the log head before a consume answer is released.
type Guard struct {
	Store
	anchors *Anchorer
	failed  atomic.Pointer[string]
}

func NewGuard(st Store, a *Anchorer) *Guard { return &Guard{Store: st, anchors: a} }

// Failure is the reason of the last failed check ("" when healthy).
func (g *Guard) Failure() string {
	if p := g.failed.Load(); p != nil {
		return *p
	}
	return ""
}

func (g *Guard) SetFailure(reason string) {
	if reason == "" {
		g.failed.Store(nil)
		return
	}
	g.failed.Store(&reason)
}

func (g *Guard) Ping() error {
	if f := g.Failure(); f != "" {
		return fmt.Errorf("%w: %s", ErrIntegrity, f)
	}
	return g.Store.Ping()
}

func (g *Guard) ConsumeAuthorization(in ConsumeInput) (ConsumeResult, error) {
	if f := g.Failure(); f != "" {
		return ConsumeResult{}, fmt.Errorf("%w: %s", ErrIntegrity, f)
	}
	res, err := g.Store.ConsumeAuthorization(in)
	if err != nil || g.anchors == nil {
		return res, err
	}
	if _, aerr := g.anchors.Write(res.Chain); aerr != nil {
		// The use is committed. The caller's retry with the same attempt id replays it and writes the anchor then; until it succeeds the answer is
		// withheld, so nothing runs on a consumption that is not anchored.
		return ConsumeResult{}, fmt.Errorf("consumption committed but its anchor could not be written (retry the same attempt): %w", aerr)
	}
	return res, nil
}

// StartChecks verifies the store now and then every interval; a failure flips the guard to refusing. options is called on every run so that new
// anchors are picked up. The first check is synchronous: a store that fails it is never served.
func (g *Guard) StartChecks(ctx context.Context, in Integrity, interval time.Duration, options func() (IntegrityOptions, error), log *slog.Logger) error {
	check := func() error {
		o, err := options()
		if err != nil {
			return err
		}
		rep, err := in.VerifyIntegrity(o)
		if err != nil {
			return err
		}
		return rep.Err()
	}
	if err := check(); err != nil {
		return err
	}
	if interval <= 0 {
		return nil
	}
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if err := check(); err != nil {
				// A check that could not run (database down) is not a verdict about the data: consumption fails on its own then. Only a real
				// finding latches the refusal, and it stays until an operator restarts skgate after fixing the cause.
				var rep = err.Error()
				if g.Failure() == "" && isFinding(err) {
					g.SetFailure(rep)
					log.Error("store integrity check failed: consumption refused", "reason", rep)
				} else if !isFinding(err) {
					log.Warn("store integrity check could not run", "error", rep)
				}
			}
		}
	}()
	return nil
}

func isFinding(err error) bool {
	var ie *IntegrityError
	return errors.As(err, &ie)
}
