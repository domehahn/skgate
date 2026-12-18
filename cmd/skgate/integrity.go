package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/store"
)

// integrityFlags are shared by `serve` and `store ...`.
type integrityFlags struct {
	anchorFiles string
	minEpoch    int64
}

func parseAnchorFiles(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// integrityOptions loads the anchors named by the flags (re-read on every call: new anchors appear while the server runs).
func integrityOptions(pub ed25519.PublicKey, files []string, minEpoch int64) (store.IntegrityOptions, error) {
	o := store.IntegrityOptions{Pub: pub, MinEpoch: minEpoch}
	// A missing anchor file at the very first start is not an error (nothing was anchored yet); an unreadable or edited one is.
	var present []string
	for _, f := range files {
		if _, err := os.Stat(f); err == nil {
			present = append(present, f)
		}
	}
	anchors, err := store.ReadAnchors(pub, present...)
	if err != nil {
		return o, &store.IntegrityError{Problems: []string{err.Error()}}
	}
	o.Anchors = anchors
	return o, nil
}

func loadPub(keyFile, pubHex string) (ed25519.PublicKey, *contract.Signer, error) {
	if keyFile != "" {
		s, err := contract.LoadSigner(keyFile, "")
		if err != nil {
			return nil, nil, err
		}
		return s.PublicKey(), s, nil
	}
	b, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, nil, errors.New("give --decision-key-file or --public-key (hex Ed25519 public key)")
	}
	return ed25519.PublicKey(b), nil, nil
}

// runStore implements `skgate store epoch|bump-epoch|verify` for the PostgreSQL store (docs/STORE_INTEGRITY.md).
func runStore(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: skgate store epoch|bump-epoch|verify --dsn <dsn> ...")
	}
	sub := args[0]
	fs := flag.NewFlagSet("store "+sub, flag.ContinueOnError)
	dsn := fs.String("dsn", os.Getenv("SKGATE_STORAGE_DSN"), "PostgreSQL DSN")
	var keys signerFlags
	keys.register(fs, false) // the decision key signs the epoch; its public half verifies epoch and anchors (file or Transit)
	pubHex := fs.String("public-key", "", "hex Ed25519 public key (verify only)")
	anchors := fs.String("anchor-file", "", "comma-separated anchor files to check the database against")
	minEpoch := fs.Int64("min-epoch", 0, "lowest acceptable store epoch")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	st, err := store.NewStore("postgres", "", *dsn)
	if err != nil {
		return err
	}
	in, ok := st.(store.Integrity)
	if !ok {
		return errors.New("the store has no integrity support")
	}
	switch sub {
	case "epoch":
		e, err := in.Epoch()
		if err != nil {
			return err
		}
		h, err := in.ChainHead()
		if err != nil {
			return err
		}
		return printJSON(map[string]any{"epoch": e, "chain_head": h})
	case "bump-epoch":
		signer, err := keys.decisionSigner()
		if err != nil {
			return err
		}
		if signer == nil {
			return errors.New("bump-epoch needs --decision-key-transit or --decision-key-file: an epoch only counts when the decision key signed it")
		}
		e, err := in.BumpEpoch(signer, time.Now())
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "epoch is now %d, effective %s. Set --min-epoch %d on every skgate process: authorizations issued before now can no longer be consumed.\n", e.Epoch, e.EffectiveAt.Format(time.RFC3339), e.Epoch)
		return printJSON(e)
	case "verify":
		var pub ed25519.PublicKey
		if keys.transitAddr != "" {
			s, err := keys.decisionSigner()
			if err != nil {
				return err
			}
			pub = s.PublicKey()
		} else if pub, _, err = loadPub(keys.keyFile, *pubHex); err != nil {
			return err
		}
		o, err := integrityOptions(pub, parseAnchorFiles(*anchors), *minEpoch)
		var ie *store.IntegrityError
		if err != nil && !errors.As(err, &ie) {
			return err
		}
		var rep store.IntegrityReport
		if err == nil {
			if rep, err = in.VerifyIntegrity(o); err != nil {
				return err
			}
		} else {
			rep.Problems = ie.Problems
		}
		if e := printJSON(rep); e != nil {
			return e
		}
		return rep.Err()
	}
	return fmt.Errorf("unknown store command %q", sub)
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// guardStore wraps a PostgreSQL store with the integrity controls. It is a no-op wrapper for the file store.
func guardStore(ctx context.Context, st store.Store, signer *contract.Signer, f integrityFlags, interval time.Duration, production bool, logger *slog.Logger) (store.Store, error) {
	in, ok := st.(store.Integrity)
	if !ok {
		if f.anchorFiles != "" || f.minEpoch > 0 {
			return nil, errors.New("--anchor-file and --min-epoch need --storage postgres")
		}
		return st, nil
	}
	if signer == nil {
		if f.anchorFiles != "" || f.minEpoch > 0 {
			return nil, errors.New("--anchor-file and --min-epoch need --decision-key-file (anchors and the epoch are signed with it)")
		}
		return st, nil
	}
	files := parseAnchorFiles(f.anchorFiles)
	var anchorer *store.Anchorer
	if len(files) > 0 {
		anchorer = store.NewAnchorer(files[0], signer)
	}
	if production && (anchorer == nil || f.minEpoch == 0) {
		logger.Warn("store integrity is only partly configured: set --anchor-file (outside the database administrator's reach) and --min-epoch so that a restored old database or a reset of consumption state is detected", "anchor_file", anchorer != nil, "min_epoch", f.minEpoch)
	}
	g := store.NewGuard(st, anchorer)
	pub := signer.PublicKey()
	err := g.StartChecks(ctx, in, interval, func() (store.IntegrityOptions, error) { return integrityOptions(pub, files, f.minEpoch) }, logger)
	if err != nil {
		return nil, fmt.Errorf("refusing to serve: %w", err)
	}
	return g, nil
}
