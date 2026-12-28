package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/domehahn/skgate/internal/fsutil"
	"github.com/domehahn/skgate/internal/trustbundle"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/domehahn/skgate/internal/admission"
	"github.com/domehahn/skgate/internal/api"
	"github.com/domehahn/skgate/internal/auth"
	"github.com/domehahn/skgate/internal/contract"
	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/store"
)

var Version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "version":
		fmt.Println(Version)
		return nil
	case "policy":
		return runPolicy(args[1:])
	case "evaluate":
		return runEvaluate(args[1:])
	case "serve":
		return runServe(args[1:])
	case "doctor":
		return runDoctor(args[1:])
	case "promote":
		return runPromote(args[1:])
	case "revoke":
		return runRevoke(args[1:])
	case "promotions":
		return runPromotions(args[1:])
	case "revocations":
		return runRevocations(args[1:])
	case "quarantine":
		return runQuarantine(args[1:])
	case "unquarantine":
		return runUnquarantine(args[1:])
	case "quarantines":
		return runQuarantines(args[1:])
	case "reassess":
		return runReassess(args[1:])
	case "affected":
		return runAffected(args[1:])
	case "inventory":
		return runInventory(args[1:])
	case "backup":
		return runBackup(args[1:])
	case "restore":
		return runRestore(args[1:])
	case "keygen":
		return runKeygen(args[1:])
	case "store":
		return runStore(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func usage() error {
	fmt.Println("skgate - agent skill admission and governance plane\n\ncommands: version, policy validate, evaluate, serve, doctor, promote, revoke, promotions, revocations, quarantine, unquarantine, quarantines, reassess, affected, inventory, backup, restore, keygen")
	return nil
}

func runPolicy(args []string) error {
	if len(args) == 0 || args[0] != "validate" {
		return errors.New("usage: skgate policy validate (--policy <file> | --dir <directory>)")
	}
	fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
	path := fs.String("policy", "", "policy JSON file")
	dir := fs.String("dir", "", "validate every skgate policy file below this directory (inventory for upgrades, see docs/MIGRATION.md)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if (*path == "") == (*dir == "") {
		return errors.New("exactly one of --policy and --dir is required")
	}
	if *path != "" {
		p, err := policy.Load(*path)
		if err != nil {
			return err
		}
		fmt.Printf("policy %q valid (schema %s)\n", p.Name, p.SchemaVersion)
		return nil
	}
	return validateDir(*dir, os.Stdout)
}

// validateDir validates every JSON file below dir that looks like a skgate policy (schema_version, environments and assurance members) and
// reports one line per file. It returns an error when any of them is invalid, so it can gate a pipeline.
func validateDir(dir string, out io.Writer) error {
	found, bad := 0, 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" || n == "vendor" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".json") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		var probe map[string]json.RawMessage
		if json.Unmarshal(raw, &probe) != nil || probe["schema_version"] == nil || probe["environments"] == nil || probe["assurance"] == nil {
			return nil // not a skgate policy
		}
		found++
		if _, err := policy.Load(path); err != nil {
			bad++
			fmt.Fprintf(out, "INVALID %s: %v\n", path, err)
			return nil
		}
		fmt.Fprintf(out, "ok      %s\n", path)
		return nil
	})
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d policy file(s) found, %d invalid\n", found, bad)
	if bad > 0 {
		return fmt.Errorf("%d policy file(s) must be upgraded (docs/MIGRATION.md)", bad)
	}
	return nil
}

func runEvaluate(args []string) error {
	fs := flag.NewFlagSet("evaluate", flag.ContinueOnError)
	pp := fs.String("policy", "", "policy JSON")
	in := fs.String("input", "", "evaluation request JSON")
	out := fs.String("output", "", "output file (default stdout)")
	dd := fs.String("data-dir", "./data", "data directory for file store")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN connection string for postgres engine")
	var keys signerFlags
	keys.register(fs, false)
	gateID := fs.String("gate-id", os.Getenv("SKGATE_GATE_ID"), "identity of this gate, signed into Decision Contract v1.1 (required with --production)")
	prod := fs.Bool("production", false, "refuse test-only policy switches, inline trust roots and file keys; require the production invariants, a Transit decision key, a gate id and a trust registry")
	bundleFile := fs.String("trust-bundle", "", "root-signed trust registry (required by --production)")
	rootKeyFile := fs.String("trust-root-key-file", "", "pinned root public key(s), hex, one per line")
	trustState := fs.String("trust-state", "", "persistent state of the installed registry")
	trustGenesis := fs.Bool("trust-genesis", false, "install the FIRST registry (only valid when there is no trust state)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pp == "" || *in == "" {
		return errors.New("--policy and --input are required")
	}
	p, err := policy.Load(*pp)
	if err != nil {
		return err
	}
	if p, err = applyTrustBundle(p, *bundleFile, *rootKeyFile, *trustState, *trustGenesis, time.Now()); err != nil {
		return err
	}
	b, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	var req admission.EvaluationRequest
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		return fmt.Errorf("evaluation request: %w", err)
	}
	if *prod {
		if err := p.ValidateProduction(); err != nil {
			return err
		}
		if keys.keyFile == "" && keys.transitAddr == "" {
			return errors.New("--production requires --decision-key-transit (a decision key in OpenBao Transit)")
		}
		if keys.keyFile != "" {
			return errFileKeyInProduction("decision", "--decision-key-transit")
		}
	}
	if err := checkGateID(*gateID, *prod); err != nil {
		return err
	}
	signer, err := keys.decisionSigner()
	if err != nil {
		return err
	}
	if *prod {
		if err := requireCustody(signer, "decision", "--decision-key-transit"); err != nil {
			return err
		}
	}

	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return fmt.Errorf("storage initialization failed: %w", err)
	}
	evaluator := admission.New(p).WithProduction(*prod).WithGateID(*gateID)
	if st != nil {
		evaluator = evaluator.WithRevocations(st).WithQuarantines(st)
	}
	if signer != nil {
		evaluator = evaluator.WithSigner(signer)
	}

	d := evaluator.EvaluateAs(req, cliIdentity())
	if st != nil {
		if err := st.SaveDecision(d); err != nil {
			return fmt.Errorf("cannot record the decision: %w", err)
		}
	}
	enc, _ := json.MarshalIndent(d, "", "  ")
	enc = append(enc, '\n')
	if *out != "" {
		return os.WriteFile(*out, enc, 0o600)
	}
	_, err = os.Stdout.Write(enc)
	return err
}

func runDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	pp := fs.String("policy", "", "policy JSON")
	dd := fs.String("data-dir", "./data", "data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pp == "" {
		return errors.New("--policy is required")
	}
	if _, err := policy.Load(*pp); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if err := os.MkdirAll(*dd, 0o700); err != nil {
		return err
	}
	probe := filepath.Join(*dd, ".write-probe")
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return err
	}
	_ = os.Remove(probe)
	fmt.Println("doctor: PASS")
	return nil
}

func runPromote(args []string) error {
	fs := flag.NewFlagSet("promote", flag.ContinueOnError)
	decisionID := fs.String("decision-id", "", "decision_id of prior ALLOW admission decision (required)")
	digest := fs.String("digest", "", "artifact digest (sha256:<hex>)")
	env := fs.String("env", "", "target environment")
	reason := fs.String("reason", "", "promotion reason")
	tenant := fs.String("tenant", "", "tenant of the decision (must equal the tenant the decision was made for)")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *decisionID == "" || *digest == "" || *env == "" {
		return errors.New("--decision-id, --digest, and --env are required")
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	p := store.Promotion{DecisionID: *decisionID, Digest: *digest, Environment: *env, Tenant: *tenant, PromotedBy: cliIdentity(), Reason: *reason}
	if err := st.Promote(p); err != nil {
		return err
	}
	fmt.Printf("promoted digest %s (decision %s) to environment %q\n", *digest, *decisionID, *env)
	return nil
}

func runRevoke(args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ContinueOnError)
	digest := fs.String("digest", "", "artifact digest (sha256:<hex>)")
	env := fs.String("env", "", "target environment (optional)")
	reason := fs.String("reason", "", "revocation reason")
	tenant := fs.String("tenant", "", "revoke for this tenant only (default: every tenant)")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *digest == "" {
		return errors.New("--digest is required")
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	r := store.Revocation{Digest: *digest, Environment: *env, Tenant: *tenant, RevokedBy: cliIdentity(), Reason: *reason}
	if err := st.Revoke(r); err != nil {
		return err
	}
	fmt.Printf("revoked digest %s (environment %q)\n", *digest, *env)
	return nil
}

func runPromotions(args []string) error {
	fs := flag.NewFlagSet("promotions", flag.ContinueOnError)
	env := fs.String("env", "", "filter by environment")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	list, err := st.GetPromotions(*env)
	if err != nil {
		return err
	}
	enc, _ := json.MarshalIndent(list, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runRevocations(args []string) error {
	fs := flag.NewFlagSet("revocations", flag.ContinueOnError)
	env := fs.String("env", "", "filter by environment")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	list, err := st.GetRevocations(*env)
	if err != nil {
		return err
	}
	enc, _ := json.MarshalIndent(list, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runQuarantine(args []string) error {
	fs := flag.NewFlagSet("quarantine", flag.ContinueOnError)
	digest := fs.String("digest", "", "artifact digest (sha256:<hex>)")
	env := fs.String("env", "", "target environment (optional)")
	reason := fs.String("reason", "", "quarantine reason")
	tenant := fs.String("tenant", "", "quarantine for this tenant only (default: every tenant)")
	incidentID := fs.String("incident-id", "", "incident ID reference")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *digest == "" {
		return errors.New("--digest is required")
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	q := store.Quarantine{Digest: *digest, Environment: *env, Tenant: *tenant, QuarantinedBy: cliIdentity(), Reason: *reason, IncidentID: *incidentID}
	if err := st.Quarantine(q); err != nil {
		return err
	}
	fmt.Printf("quarantined digest %s (environment %q)\n", *digest, *env)
	return nil
}

func runUnquarantine(args []string) error {
	fs := flag.NewFlagSet("unquarantine", flag.ContinueOnError)
	id := fs.String("id", "", "quarantine ID or digest")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *id == "" {
		return errors.New("--id (quarantine ID or digest) is required")
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	if err := st.Unquarantine(*id); err != nil {
		return err
	}
	fmt.Printf("unquarantined %s\n", *id)
	return nil
}

func runQuarantines(args []string) error {
	fs := flag.NewFlagSet("quarantines", flag.ContinueOnError)
	env := fs.String("env", "", "filter by environment")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	list, err := st.GetQuarantines(*env)
	if err != nil {
		return err
	}
	enc, _ := json.MarshalIndent(list, "", "  ")
	fmt.Println(string(enc))
	return nil
}

// runReassess re-evaluates earlier decisions against the current policy, revocations and quarantines. It needs the signed evidence of each
// decision (--evidence-dir/<hex digest>.json, a DSSE security evidence envelope): skgate never invents evidence, so a decision without
// retrievable signed evidence is reported as REASSESS_REQUIRED and is not turned into an ALLOW.
func runReassess(args []string) error {
	fs := flag.NewFlagSet("reassess", flag.ContinueOnError)
	pp := fs.String("policy", "", "policy JSON file (required)")
	evDir := fs.String("evidence-dir", "", "directory with <sha256 hex of the artifact>.json signed security evidence envelopes")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	var keys signerFlags
	keys.register(fs, false)
	gateID := fs.String("gate-id", os.Getenv("SKGATE_GATE_ID"), "identity of this gate, signed into Decision Contract v1.1")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pp == "" {
		return errors.New("--policy is required")
	}
	if err := checkGateID(*gateID, false); err != nil {
		return err
	}
	p, err := policy.Load(*pp)
	if err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	decs, err := st.GetDecisions()
	if err != nil {
		return err
	}
	evaluator := admission.New(p).WithRevocations(st).WithQuarantines(st).WithGateID(*gateID)
	signer, err := keys.decisionSigner()
	if err != nil {
		return err
	}
	if signer != nil {
		evaluator = evaluator.WithSigner(signer)
	}
	var newDecisions []admission.Decision
	for _, oldDec := range decs {
		req := admission.EvaluationRequest{Subject: oldDec.Subject, Environment: oldDec.Environment, Evidence: admission.Evidence{SubjectDigest: oldDec.Subject.Digest}}
		var env *attestation.DSSEEnvelope
		if *evDir != "" {
			hexDigest := strings.TrimPrefix(oldDec.Subject.Digest, "sha256:")
			if filepath.Base(hexDigest) == hexDigest { // the digest comes from the store; still never build a path from anything but one path element
				if raw, rerr := os.ReadFile(filepath.Join(*evDir, hexDigest+".json")); rerr == nil {
					var e attestation.DSSEEnvelope
					if json.Unmarshal(raw, &e) == nil {
						env = &e
					}
				}
			}
		}
		if env == nil {
			nd := admission.Decision{
				SchemaVersion: admission.DecisionSchemaVersion, DecisionID: "reassess-" + oldDec.DecisionID, Decision: admission.ReassessRequired,
				Subject: oldDec.Subject, Environment: oldDec.Environment, PolicyName: p.Name, EvaluatedAt: time.Now().UTC(), ExpiresAt: time.Now().UTC(),
				RequestedBy: cliIdentity(),
				Reasons:     []admission.Reason{{Code: "SKGATE-REASSESS-NO-EVIDENCE", Message: "no signed security evidence is available for this artifact; re-run skil and evaluate again"}},
			}
			if err := st.SaveDecision(nd); err != nil && !strings.Contains(err.Error(), "already exists") {
				return err
			}
			newDecisions = append(newDecisions, nd)
			continue
		}
		req.Evidence.SecurityEvidence = env
		newDec := evaluator.EvaluateAs(req, cliIdentity())
		if err := st.SaveDecision(newDec); err != nil {
			return err
		}
		newDecisions = append(newDecisions, newDec)
	}
	enc, _ := json.MarshalIndent(newDecisions, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runAffected(args []string) error {
	fs := flag.NewFlagSet("affected", flag.ContinueOnError)
	env := fs.String("env", "", "filter by environment")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	revs, err := st.GetRevocations(*env)
	if err != nil {
		return err
	}
	quars, err := st.GetQuarantines(*env)
	if err != nil {
		return err
	}
	affectedSet := make(map[string]map[string]string)
	for _, r := range revs {
		if _, ok := affectedSet[r.Digest]; !ok {
			affectedSet[r.Digest] = make(map[string]string)
		}
		affectedSet[r.Digest]["revocation"] = r.Reason
	}
	for _, q := range quars {
		if _, ok := affectedSet[q.Digest]; !ok {
			affectedSet[q.Digest] = make(map[string]string)
		}
		affectedSet[q.Digest]["quarantine"] = q.Reason
	}
	enc, _ := json.MarshalIndent(affectedSet, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runInventory(args []string) error {
	fs := flag.NewFlagSet("inventory", flag.ContinueOnError)
	env := fs.String("env", "", "filter by environment")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	decs, err := st.GetDecisions()
	if err != nil {
		return err
	}
	type InventoryItem struct {
		Name        string    `json:"name"`
		Version     string    `json:"version"`
		Digest      string    `json:"digest"`
		Environment string    `json:"environment"`
		LastState   string    `json:"last_state"`
		EvaluatedAt time.Time `json:"evaluated_at"`
	}
	inventoryMap := make(map[string]InventoryItem)
	for _, d := range decs {
		if *env != "" && d.Environment != *env {
			continue
		}
		key := fmt.Sprintf("%s:%s", d.Subject.Digest, d.Environment)
		inventoryMap[key] = InventoryItem{
			Name:        d.Subject.Name,
			Version:     d.Subject.Version,
			Digest:      d.Subject.Digest,
			Environment: d.Environment,
			LastState:   d.Decision,
			EvaluatedAt: d.EvaluatedAt,
		}
	}
	var list []InventoryItem
	for _, item := range inventoryMap {
		list = append(list, item)
	}
	enc, _ := json.MarshalIndent(list, "", "  ")
	fmt.Println(string(enc))
	return nil
}

func runBackup(args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	dd := fs.String("data-dir", "./data", "data directory")
	out := fs.String("out", "", "output backup file path")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("--out backup file path is required")
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	b, err := st.Backup()
	if err != nil {
		return err
	}
	return os.WriteFile(*out, b, 0o600)
}

func runRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ContinueOnError)
	dd := fs.String("data-dir", "./data", "data directory")
	in := fs.String("in", "", "input backup file path")
	storage := fs.String("storage", "file", "storage engine (file, postgres)")
	dsn := fs.String("dsn", "", "database DSN for postgres engine")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *in == "" {
		return errors.New("--in backup file path is required")
	}
	data, err := os.ReadFile(*in)
	if err != nil {
		return err
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	if err := st.Restore(data); err != nil {
		return err
	}
	if _, ok := st.(store.Integrity); ok {
		fmt.Fprintln(os.Stderr, "restored. A restore can re-open authorizations that were spent after the backup: now run `skgate store bump-epoch --decision-key-file ...` and raise --min-epoch on every skgate process (docs/STORE_INTEGRITY.md).")
	}
	return nil
}

// cliIdentity is the audit identity of a local CLI action: the operating system user. It cannot be chosen by a flag.
func cliIdentity() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return "cli:" + u.Username
	}
	if n := os.Getenv("USER"); n != "" {
		return "cli:" + n
	}
	return "cli:unknown"
}

// checkListenAddr refuses to expose a non-production server beyond the loopback interface unless the operator says so explicitly. An empty
// host (":8081") listens on every interface and is therefore not loopback.
func checkListenAddr(addr string, production, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("--addr %q: %w", addr, err)
	}
	loopback := host == "localhost"
	if ip := net.ParseIP(host); ip != nil {
		loopback = ip.IsLoopback()
	}
	if !loopback && !production && !allowNonLoopback {
		return fmt.Errorf("refusing to listen on %q: a non-production server is bound to the loopback interface only; use --production or the explicit --allow-non-loopback flag", addr)
	}
	return nil
}

const minTokenLength = 16

func runKeygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	priv := fs.String("out", "", "file for the hex Ed25519 private key (owner-only: mode 0600 on unix, an owner-only DACL on Windows; must not exist)")
	pub := fs.String("pub-out", "", "file for the hex public key (what skrun --skgate-key-file holds)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *priv == "" || *pub == "" {
		return errors.New("--out and --pub-out are required")
	}
	pk, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := fsutil.CreatePrivate(*priv) // 0600 on unix, an owner-only protected DACL on Windows; never overwrites
	if err != nil {
		return err
	}
	if _, err := f.WriteString(hex.EncodeToString(sk) + "\n"); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.WriteFile(*pub, []byte(hex.EncodeToString(pk)+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("key id %s\n", contract.KeyID(pk))
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	pp := fs.String("policy", "", "policy JSON")
	addr := fs.String("addr", "127.0.0.1:8081", "listen address (non-loopback needs --production or --allow-non-loopback)")
	dd := fs.String("data-dir", "./data", "data directory")
	storage := fs.String("storage", getEnvOrDefault("SKGATE_STORAGE_ENGINE", "file"), "storage engine (file, postgres)")
	dsn := fs.String("dsn", os.Getenv("SKGATE_STORAGE_DSN"), "database DSN for postgres engine")
	issuer := fs.String("oidc-issuer", os.Getenv("SKGATE_OIDC_ISSUER"), "expected OIDC JWT issuer (iss)")
	audience := fs.String("oidc-audience", os.Getenv("SKGATE_OIDC_AUDIENCE"), "expected OIDC JWT audience (aud)")
	prod := fs.Bool("production", false, "fail closed: refuse test-only policy switches and file keys, require the production invariants, a Transit decision key and a gate id")
	var keys signerFlags
	keys.register(fs, true)
	gateID := fs.String("gate-id", os.Getenv("SKGATE_GATE_ID"), "identity of this gate, signed into Decision Contract v1.1 and the revocation feed (required with --production)")
	bundleFile := fs.String("trust-bundle", os.Getenv("SKGATE_TRUST_BUNDLE"), "root-signed trust registry (DSSE application/vnd.skgate.trust-registry.v1+json); required when the policy says signatures.trust_bundle")
	rootKeyFile := fs.String("trust-root-key-file", os.Getenv("SKGATE_TRUST_ROOT_KEY_FILE"), "pinned root public key(s), hex, one per line (the only thing trusted out of band)")
	trustState := fs.String("trust-state", os.Getenv("SKGATE_TRUST_STATE"), "persistent state of the installed registry (rollback and chain protection)")
	trustGenesis := fs.Bool("trust-genesis", false, "install the FIRST registry (only valid when there is no trust state)")
	ttl := fs.Duration("decision-ttl", 24*time.Hour, "validity of a decision (never longer than the signed evidence)")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "allow a NON-production server to listen beyond the loopback interface (unsafe)")
	var ifl integrityFlags
	fs.StringVar(&ifl.anchorFiles, "anchor-file", os.Getenv("SKGATE_ANCHOR_FILE"), "postgres: file that receives a signed anchor of the consumption log before every consume answer (first file is written; all are checked); keep it where the database administrator cannot write")
	fs.Int64Var(&ifl.minEpoch, "min-epoch", envInt("SKGATE_MIN_EPOCH"), "postgres: refuse to serve when the database's signed store epoch is below this (raise it after every restore)")
	integrityEvery := fs.Duration("integrity-interval", time.Minute, "postgres: re-verify the consumption log and the anchors this often; a finding makes skgate refuse to consume until restarted (0 disables the periodic check, the startup check always runs)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pp == "" {
		return errors.New("--policy is required")
	}
	if err := checkListenAddr(*addr, *prod, *allowNonLoopback); err != nil {
		return err
	}
	token := os.Getenv("SKGATE_API_TOKEN")
	if len(token) < minTokenLength {
		return fmt.Errorf("SKGATE_API_TOKEN is required in every mode (at least %d characters): there is no anonymous access", minTokenLength)
	}
	if *ttl <= 0 || *ttl > contract.MaxLifetime {
		return fmt.Errorf("--decision-ttl must be between 1ns and %s", contract.MaxLifetime)
	}
	p, err := policy.Load(*pp)
	if err != nil {
		return err
	}
	if p, err = applyTrustBundle(p, *bundleFile, *rootKeyFile, *trustState, *trustGenesis, time.Now()); err != nil {
		return err
	}
	if *prod {
		if err := p.ValidateProduction(); err != nil {
			return err
		}
		// D8: production never reads a key file; the decision (and evaluation-authorizer) keys live in OpenBao Transit.
		if keys.keyFile != "" {
			return errFileKeyInProduction("decision", "--decision-key-transit")
		}
		if keys.evalKeyFile != "" {
			return errFileKeyInProduction("evaluation-authorizer", "--evaluation-authorizer-key-transit-key")
		}
		if keys.transitAddr == "" {
			return errors.New("--production requires --decision-key-transit: skrun accepts only signed decisions, and production keys live in OpenBao Transit (decision D8)")
		}
	}
	if err := checkGateID(*gateID, *prod); err != nil {
		return err
	}
	signer, err := keys.decisionSigner()
	if err != nil {
		return err
	}
	if *prod {
		if err := requireCustody(signer, "decision", "--decision-key-transit"); err != nil {
			return err
		}
	}
	st, err := store.NewStore(*storage, *dd, *dsn)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	intCtx, stopIntegrity := context.WithCancel(context.Background())
	defer stopIntegrity()
	if st, err = guardStore(intCtx, st, signer, ifl, *integrityEvery, *prod, logger); err != nil {
		return err
	}
	ev := admission.New(p).WithRevocations(st).WithQuarantines(st).WithGateID(*gateID)
	ev.DecisionTTL = *ttl
	if signer != nil {
		ev = ev.WithSigner(signer)
		logger.Info("decision signing enabled", "key_id", signer.KeyID(), "public_key_hex", signer.PublicKeyHex(), "key_custody", signer.Custody(), "gate_id", ev.GateID)
	}
	srvAPI := api.New(ev, st, token, *prod, logger)
	if p.Evaluation != nil {
		es, err := keys.evaluationSigner()
		if err != nil {
			return err
		}
		if es == nil {
			return errors.New("policy.evaluation is configured: --evaluation-authorizer-key-transit-key (or, outside production, --evaluation-authorizer-key-file) is required (a key distinct from the decision key)")
		}
		if *prod {
			if err := requireCustody(es, "evaluation-authorizer", "--evaluation-authorizer-key-transit-key"); err != nil {
				return err
			}
		}
		if signer != nil && es.KeyID() == signer.KeyID() {
			return errors.New("the evaluation-authorizer key must not be the decision key")
		}
		srvAPI.WithEvaluationSigner(es)
		logger.Info("evaluation authorizer enabled", "key_id", es.KeyID(), "public_key_hex", es.PublicKeyHex())
	} else if keys.evalKeyFile != "" || keys.evalTransitKey != "" {
		return errors.New("an evaluation-authorizer key without policy.evaluation")
	}
	authenticator, err := buildAuthenticator(token, *issuer, *audience, os.Getenv)
	if err != nil {
		return err
	}
	srvAPI.WithAuthenticator(authenticator)

	srv := &http.Server{
		Addr:              *addr,
		Handler:           srvAPI.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		logger.Info("skgate listening", "addr", *addr, "production", *prod, "storage", *storage)
		errCh <- srv.ListenAndServe()
	}()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-sig:
		ctx2, c2 := contextWithTimeout(10 * time.Second)
		defer c2()
		return srv.Shutdown(ctx2)
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

func getEnvOrDefault(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

// Kept local to avoid leaking context setup throughout CLI code.
func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// buildAuthenticator wires the admin token plus the narrower role tokens. SKGATE_API_TOKEN is the admin token. The runtime (skrun) and the
// authorization issuer get their own tokens: a runner can only consume authorizations and read signed status answers; an authorizer can only
// issue authorizations. The caller that only asks for admission decisions (a delivery platform's worker) gets SKGATE_EVALUATOR_TOKEN: it can
// evaluate and read revocations, promotions and quarantines, and can neither revoke, quarantine nor promote. Without it that caller had to hold
// the admin token, and the separation of promotion and revocation from evaluation existed for JWT callers only. SKGATE_PROMOTER_TOKEN,
// SKGATE_SECURITY_REVIEWER_TOKEN and SKGATE_AUDITOR_TOKEN give the remaining roles a static credential of their own. SKGATE_VIEWER_TOKEN is
// for a caller that only follows revocations (a platform's sweep that stops runs of a revoked skill): it reads revocations, the signed feed,
// promotions and quarantines, and can neither evaluate nor read decisions. All tokens must be long enough and distinct, otherwise the
// separation of roles would be fiction.
func buildAuthenticator(adminToken, issuer, audience string, getenv func(string) string) (*auth.Authenticator, error) {
	authenticator := auth.NewAuthenticator(adminToken, nil).WithIssuer(issuer).WithAudience(audience)
	seen := map[string]string{adminToken: "SKGATE_API_TOKEN"}
	for _, t := range []struct {
		env  string
		role auth.Role
	}{{"SKGATE_RUNNER_TOKEN", auth.RoleRunner}, {"SKGATE_AUTHORIZER_TOKEN", auth.RoleAuthorizer}, {"SKGATE_EVALUATION_ISSUER_TOKEN", auth.RoleEvaluationIssuer},
		{"SKGATE_EVALUATOR_TOKEN", auth.RoleEvaluator}, {"SKGATE_PROMOTER_TOKEN", auth.RolePromoter},
		{"SKGATE_SECURITY_REVIEWER_TOKEN", auth.RoleSecurityReviewer}, {"SKGATE_AUDITOR_TOKEN", auth.RoleAuditor},
		{"SKGATE_VIEWER_TOKEN", auth.RoleViewer}} {
		v := getenv(t.env)
		if v == "" {
			continue
		}
		if len(v) < minTokenLength {
			return nil, fmt.Errorf("%s must be at least %d characters", t.env, minTokenLength)
		}
		if other, dup := seen[v]; dup {
			return nil, fmt.Errorf("%s must differ from %s: roles are separated by distinct credentials", t.env, other)
		}
		seen[v] = t.env
		authenticator.RegisterAPIToken(v, t.role)
	}
	return authenticator, nil
}

// applyTrustBundle installs the keys of a verified, current, rollback-checked trust registry into the policy. A policy that says trust_bundle refuses
// to run without one; a policy that does not say so refuses a bundle (no mixing, no silent override).
func applyTrustBundle(p policy.Policy, bundleFile, rootKeyFile, statePath string, genesis bool, now time.Time) (policy.Policy, error) {
	if !p.Signatures.TrustBundle {
		if bundleFile != "" || rootKeyFile != "" || genesis {
			return p, errors.New("a trust bundle was given but the policy does not say signatures.trust_bundle: refusing to mix inline keys with a registry")
		}
		return p, nil
	}
	if bundleFile == "" || rootKeyFile == "" || statePath == "" {
		return p, errors.New("policy.signatures.trust_bundle is set: --trust-bundle, --trust-root-key-file and --trust-state are required (there is no trust on first use)")
	}
	rb, err := os.ReadFile(rootKeyFile)
	if err != nil {
		return p, err
	}
	roots, err := trustbundle.ParseRootKeys(rb)
	if err != nil {
		return p, err
	}
	raw, err := os.ReadFile(bundleFile)
	if err != nil {
		return p, err
	}
	var env attestation.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return p, fmt.Errorf("trust bundle: %w", err)
	}
	v, err := trustbundle.Verify(env, roots, now)
	if err != nil {
		return p, err
	}
	if err := trustbundle.Accept(v, statePath, genesis, now); err != nil {
		return p, err
	}
	return p.WithRegistryKeys(v.Bundle.TrustedKeys, v.Bundle.ApproverKeys)
}

func envInt(key string) int64 {
	var n int64
	_, _ = fmt.Sscanf(os.Getenv(key), "%d", &n)
	return n
}
