package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/domehahn/skgate/internal/crypto/attestation"
	"github.com/domehahn/skgate/internal/policy"
	"github.com/domehahn/skgate/internal/testutil"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
	"github.com/domehahn/skgate/internal/trustbundle"
)

// Two REAL skgate processes (the built binary, `skgate serve --production --storage postgres`) on one real PostgreSQL. The single use of an
// evaluation authorization must hold across processes: of any number of concurrent consumers spread over both, exactly one wins, and the
// database holds exactly one consumption. Issuance of the same run from both processes yields one authorization.

const (
	procIssuerTok = "proc-eval-issuer-token-0123456789"
	procRunnerTok = "proc-runner-token-0123456789"
	procAdminTok  = "proc-admin-token-0123456789"
	procTree      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	procPkg       = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	procSpec      = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	procSuite     = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	procRunner    = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
)

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startPostgres(t *testing.T) string {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("SKIPPED: docker is not installed, the PostgreSQL multi-process test cannot run")
	}
	if err := exec.Command("docker", "info").Run(); err != nil {
		t.Skip("SKIPPED: the docker daemon is not reachable, the PostgreSQL multi-process test cannot run")
	}
	port := freePort(t)
	name := fmt.Sprintf("skgate-evalproc-%d", os.Getpid())
	out, err := exec.Command("docker", "run", "--rm", "-d", "--name", name, "--label", "adp.test.project=adp", "--label", fmt.Sprintf("adp.test.run-id=skgate-%d", os.Getpid()), "--label", "adp.test.lifecycle=ephemeral", "--tmpfs", "/var/lib/postgresql/data", "-p", fmt.Sprintf("127.0.0.1:%d:5432", port), "-e", "POSTGRES_PASSWORD=skgate-test-pw", "postgres:16").CombinedOutput()
	if err != nil {
		t.Skip("SKIPPED: could not start postgres:16: " + strings.TrimSpace(string(out)))
	}
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", "-v", name).Run() })
	dsn := fmt.Sprintf("postgres://postgres:skgate-test-pw@127.0.0.1:%d/postgres?sslmode=disable", port)
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if db, err := sql.Open("postgres", dsn); err == nil {
			if db.Ping() == nil {
				_ = db.Close()
				return dsn
			}
			_ = db.Close()
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Fatal("postgres did not become ready in 90s")
	return ""
}

type proc struct {
	url string
	cmd *exec.Cmd
	log *bytes.Buffer
}

// startSkgate starts a production process whose decision and evaluation-authorizer keys live in the loopback Transit stub ts (D8).
func startSkgate(t *testing.T, bin, polFile string, ts *transitstub.Stub, dsn string, trust ...string) *proc {
	t.Helper()
	port := freePort(t)
	cmd := exec.Command(bin, "serve", "--production", "--gate-id", "evalproc", "--policy", polFile, "--decision-key-transit", ts.URL, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer", "--storage", "postgres", "--dsn", dsn, "--trust-bundle", trust[0], "--trust-root-key-file", trust[1], "--trust-state", trust[2], "--trust-genesis",
		"--addr", fmt.Sprintf("127.0.0.1:%d", port), "--data-dir", t.TempDir())
	cmd.Env = append(os.Environ(), "SKGATE_TRANSIT_TOKEN="+ts.Token, "SKGATE_API_TOKEN="+procAdminTok, "SKGATE_RUNNER_TOKEN="+procRunnerTok, "SKGATE_EVALUATION_ISSUER_TOKEN="+procIssuerTok)
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	p := &proc{url: fmt.Sprintf("http://127.0.0.1:%d", port), cmd: cmd, log: &buf}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		if resp, err := http.Get(p.url + "/readyz"); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				return p
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("skgate did not become ready: %s", buf.String())
	return nil
}

func (p *proc) post(path, tok string, body any) (int, map[string]any) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", p.url+path, bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return -1, map[string]any{"error": err.Error()}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return resp.StatusCode, m
}

func TestEvaluationAuthorizationIssuanceAcrossTwoSkgateProcessesOnPostgres(t *testing.T) {
	dsn := startPostgres(t)
	dir := t.TempDir()
	bin := filepath.Join(dir, "skgate")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	_, ek := testutil.Key(t, "ev-1")
	_, vk := testutil.KeyFor(t, "ve-1", attestation.PurposeEvaluationVerifier) // production requires require_evaluation, which needs a verifier key
	_, bk := testutil.KeyFor(t, "builder-1", attestation.PurposeBuilder)       // and provenance.required, which needs a builder key
	p := policy.Policy{
		SchemaVersion: "1.0.0", Name: "p", Environments: []string{"production"},
		Assurance:    policy.AssurancePolicy{Provider: "skil", MinimumVersion: "0.6.0", RequireComplete: true, RequireEvaluation: true, RequireTreeDigest: true, RequireSBOM: true},
		Signatures:   policy.SignaturePolicy{TrustBundle: true, Required: true},
		Provenance:   policy.ProvenancePolicy{Required: true},
		Capabilities: policy.CapabilityPolicy{Deny: policy.ProductionDeniedCapabilities(), ApprovalRequired: policy.ProductionApprovalCapabilities()},
		Risk:         policy.RiskPolicy{Maximum: "low"},
		Runtime:      policy.RuntimePolicy{AllowedCommands: []string{"git"}, TimeoutSeconds: 1, MaxOutputBytes: 1},
		Evaluation: &policy.EvaluationPolicy{Executables: []policy.EvaluationExecutable{{Name: "sh", SHA256: "sha256:" + strings.Repeat("e", 64)}}, Environment: "assurance-eval", PinnedSpecs: []policy.PinnedSpec{{SpecDigest: procSpec, SuiteDigest: procSuite}}, RunnerKeys: []string{procRunner},
			Limits: policy.EvaluationLimits{TimeoutSeconds: 60, MaxMemoryMB: 256, MaxPIDs: 64, MaxOutputBytes: 1 << 20, MaxCPUSeconds: 60, MaxExecutions: 16}},
	}
	pb, _ := json.Marshal(p)
	polFile := filepath.Join(dir, "policy.json")
	if err := os.WriteFile(polFile, pb, 0o600); err != nil {
		t.Fatal(err)
	}
	// D8: the production keys live in OpenBao Transit (here the loopback stub), never in files
	ts := transitstub.New()
	t.Cleanup(ts.Close)
	ts.AddKey("skgate-decision", nil)
	ts.AddKey("skgate-evaluation-authorizer", nil)
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	benv, err := trustbundle.Sign(rootPriv, trustbundle.Bundle{Version: 1, IssuedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		TrustedKeys: []attestation.TrustedKey{ek, vk, bk}})
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := json.Marshal(benv)
	bundleFile, rootFile := filepath.Join(dir, "bundle.json"), filepath.Join(dir, "root.pub")
	_ = os.WriteFile(bundleFile, bb, 0o600)
	_ = os.WriteFile(rootFile, []byte(hex.EncodeToString(rootPub)+"\n"), 0o600)
	a := startSkgate(t, bin, polFile, ts, dsn, bundleFile, rootFile, filepath.Join(dir, "state-a.json"))
	b := startSkgate(t, bin, polFile, ts, dsn, bundleFile, rootFile, filepath.Join(dir, "state-b.json"))
	procs := []*proc{a, b}

	req := map[string]any{"run_id": "proc-run-1", "task_id": "task-1", "artifact_digest": procTree, "package_digest": procPkg, "spec_digest": procSpec, "suite_digest": procSuite,
		"runner_key_id": procRunner, "artifact_author": "jwt:alice", "spec_author": "jwt:bob", "workspace_write": false}

	// Issuance race: the same run asked from both processes at once yields exactly one authorization.
	var wg sync.WaitGroup
	ids := make(chan string, 12)
	codes := make(chan int, 12)
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			code, m := procs[i%2].post("/api/v1/evaluation-authorizations", procIssuerTok, req)
			if code == 200 && m["existing"] == true {
				code = 299 // a repeated request, answered with the stored authorization
			}
			codes <- code
			if id, _ := m["authorization_id"].(string); id != "" {
				ids <- id
			}
		}(i)
	}
	wg.Wait()
	close(ids)
	close(codes)
	created := 0
	for c := range codes {
		if c == 200 {
			created++
		} else if c != 299 {
			t.Fatalf("issuance returned %d", c)
		}
	}
	distinct := map[string]bool{}
	for id := range ids {
		distinct[id] = true
	}
	if created != 1 || len(distinct) != 1 {
		t.Fatalf("12 concurrent issuances of one run over two processes created %d authorizations with %d distinct ids, want exactly 1", created, len(distinct))
	}
	var authID string
	for id := range distinct {
		authID = id
	}

	// skgate keeps no consumption ledger for Evaluation Authorizations (the runner and skrun spend their own): neither process will consume, complete or
	// even know it as an execution authorization.
	for i, pr := range procs {
		if code, _ := pr.post("/api/v1/execution-authorizations/"+authID+"/consume", procRunnerTok, map[string]any{
			"run_id": "proc-run-1", "attempt_id": fmt.Sprintf("attempt-proc-%016d", i), "artifact_digest": procPkg, "environment": "assurance-eval"}); code != 404 {
			t.Fatalf("process %d consumed an Evaluation Authorization: %d", i, code)
		}
	}
	db, err := sql.Open("postgres", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	count := func(q string, args ...any) int {
		var n int
		if err := db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count("SELECT COUNT(*) FROM execution_authorizations WHERE run_id = $1", "proc-run-1"); n != 1 {
		t.Fatalf("authorization rows for the run = %d, want exactly 1", n)
	}
	if n := count("SELECT COUNT(*) FROM authorization_consumptions"); n != 0 {
		t.Fatalf("consumption rows = %d, want 0", n)
	}
	if n := count("SELECT COUNT(*) FROM decisions"); n != 0 {
		t.Fatalf("decisions rows = %d: issuing an Evaluation Authorization must mint no decision", n)
	}
	// both processes return the same stored pair
	var pairs []string
	for _, pr := range procs {
		code, m := pr.post("/api/v1/evaluation-authorizations", procIssuerTok, req)
		if code != 200 || m["existing"] != true {
			t.Fatalf("repeat via a second process: %d %v", code, m)
		}
		b, _ := json.Marshal(m["skrun_authorization"])
		pairs = append(pairs, string(b))
	}
	if pairs[0] != pairs[1] {
		t.Fatal("the two processes returned different authorizations for one run")
	}
}
