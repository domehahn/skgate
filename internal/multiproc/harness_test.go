// Package multiproc proves the multi-process, real-PostgreSQL properties of skgate: several `skgate serve --production` OS processes on ONE
// database, killed, partitioned and restarted while clients race for single-use execution authorizations.
//
// The tests need docker (a postgres:16 container on a free port) and build the real skgate binary. They are skipped, with an explicit message, when
// docker is missing and under -short. They never touch anything but their own containers (prefix skgate-mp-).
package multiproc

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
	"github.com/domehahn/skgate/internal/testutil"
	"github.com/domehahn/skgate/internal/testutil/transitstub"
	"github.com/domehahn/skgate/internal/trustbundle"
)

const (
	adminTok  = "admin-token-0123456789-abcdef"
	runnerTok = "runner-token-0123456789-abcdef"
	authzTok  = "authorizer-token-0123456789-abcdef"
	pgPass    = "skgate-mp-pw"
	digest    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

var (
	once      sync.Once
	skip      string
	pgName    string
	pgPort    int
	binDir    string
	skgateBin string
)

func freePort(t testing.TB) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func docker(args ...string) (string, error) {
	out, err := exec.Command("docker", args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// setup starts the shared PostgreSQL container and builds skgate, once per test binary.
func setup(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("SKIPPED: -short: the multi-process PostgreSQL tests did not run")
	}
	once.Do(func() {
		if _, err := exec.LookPath("docker"); err != nil {
			skip = "SKIPPED: docker is not installed, the multi-process PostgreSQL tests did not run"
			return
		}
		if err := exec.Command("docker", "info").Run(); err != nil {
			skip = "SKIPPED: the docker daemon is not reachable, the multi-process PostgreSQL tests did not run"
			return
		}
		var err error
		if binDir, err = os.MkdirTemp("", "skgate-mp-bin-"); err != nil {
			skip = err.Error()
			return
		}
		skgateBin = filepath.Join(binDir, "skgate")
		b := exec.Command("go", "build", "-o", skgateBin, "github.com/domehahn/skgate/cmd/skgate")
		if out, err := b.CombinedOutput(); err != nil {
			skip = "SKIPPED: go build skgate: " + string(out)
			return
		}
		pgPort = freePort(t)
		pgName = fmt.Sprintf("skgate-mp-%d", os.Getpid())
		// a labelled named volume: the restart test needs the data to survive a container restart, so neither tmpfs nor --rm
		if out, err := docker("volume", "create", "--label", "adp.test.project=adp", "--label", fmt.Sprintf("adp.test.run-id=skgate-%d", os.Getpid()), "--label", "adp.test.lifecycle=ephemeral", pgName); err != nil {
			skip = "SKIPPED: could not create the test volume: " + out
			return
		}
		if out, err := docker("run", "-d", "--name", pgName, "--label", "adp.test.project=adp", "--label", fmt.Sprintf("adp.test.run-id=skgate-%d", os.Getpid()), "--label", "adp.test.lifecycle=ephemeral", "-v", pgName+":/var/lib/postgresql/data", "-p", fmt.Sprintf("127.0.0.1:%d:5432", pgPort), "-e", "POSTGRES_PASSWORD="+pgPass,
			"postgres:16", "-c", "max_connections=300"); err != nil {
			skip = "SKIPPED: could not start postgres:16: " + out
			return
		}
		deadline := time.Now().Add(90 * time.Second)
		for time.Now().Before(deadline) {
			db, err := sql.Open("postgres", adminDSN("postgres"))
			if err == nil && db.Ping() == nil {
				_ = db.Close()
				return
			}
			time.Sleep(500 * time.Millisecond)
		}
		skip = "SKIPPED: postgres did not become ready in 90s"
	})
	if skip != "" {
		t.Skip(skip)
	}
}

func TestMain(m *testing.M) {
	code := m.Run()
	if pgName != "" {
		_, _ = docker("rm", "-f", "-v", pgName)
		_, _ = docker("volume", "rm", pgName) // only the volume this run created
	}
	if binDir != "" {
		_ = os.RemoveAll(binDir)
	}
	os.Exit(code)
}

func adminDSN(db string) string {
	return fmt.Sprintf("postgres://postgres:%s@127.0.0.1:%d/%s?sslmode=disable", pgPass, pgPort, db)
}

// dsnVia is a DSN for database name through host:port (a proxy, or the published port).
func dsnVia(addr, db string) string {
	return fmt.Sprintf("postgres://postgres:%s@%s/%s?sslmode=disable&connect_timeout=5", pgPass, addr, db)
}

func newDB(t *testing.T) string {
	t.Helper()
	admin, err := sql.Open("postgres", adminDSN("postgres"))
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("mp_%d", time.Now().UnixNano())
	if _, err := admin.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		a, err := sql.Open("postgres", adminDSN("postgres"))
		if err == nil {
			_, _ = a.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)")
			_ = a.Close()
		}
	})
	return name
}

func openDB(t testing.TB, db string) *sql.DB {
	d, err := sql.Open("postgres", adminDSN(db))
	if err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(4)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// fixture is the policy, decision key and evidence every process of one test shares.
type fixture struct {
	dir     string
	policy  string
	keyFile string
	pubHex  string
	// transit is the loopback OpenBao Transit stand-in holding the decision key (the same key as keyFile, which the store tooling reads) and the
	// evaluation-authorizer key a production server needs because the policy carries an evaluation block
	transit *transitstub.Stub
	// the trust registry (production refuses keys listed in the policy file): a root-signed bundle with the evidence key, the pinned root key
	bundle, rootKeyFile string
	decID               string // an ALLOW decision, evaluated once and stored in the database
	digest              string
	builderPriv         ed25519.PrivateKey
}

// proc is one skgate serve --production OS process.
type proc struct {
	t      *testing.T
	fx     *fixture
	name   string
	addr   string
	args   []string
	env    []string
	cmd    *exec.Cmd
	logs   *syncBuf
	exited chan struct{}
}

func (p *proc) base() string { return "http://" + p.addr }

func (p *proc) start() error {
	p.logs = &syncBuf{}
	p.cmd = exec.Command(skgateBin, p.args...)
	p.cmd.Env = append(os.Environ(), "SKGATE_API_TOKEN="+adminTok, "SKGATE_RUNNER_TOKEN="+runnerTok, "SKGATE_AUTHORIZER_TOKEN="+authzTok)
	p.cmd.Env = append(p.cmd.Env, p.env...)
	p.cmd.Stdout, p.cmd.Stderr = p.logs, p.logs
	if err := p.cmd.Start(); err != nil {
		return err
	}
	p.exited = make(chan struct{})
	go func(c *exec.Cmd, ch chan struct{}) { _ = c.Wait(); close(ch) }(p.cmd, p.exited)
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-p.exited:
			return fmt.Errorf("%s exited during start:\n%s", p.name, p.logs.String())
		default:
		}
		if resp, err := http.Get(p.base() + "/readyz"); err == nil {
			ok := resp.StatusCode == 200
			resp.Body.Close()
			if ok {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s not ready:\n%s", p.name, p.logs.String())
}

func (p *proc) mustStart() {
	p.t.Helper()
	if err := p.start(); err != nil {
		p.t.Fatal(err)
	}
}

func (p *proc) kill9() {
	if p.cmd != nil && p.cmd.Process != nil {
		_ = p.cmd.Process.Kill() // SIGKILL
		<-p.exited
	}
}

func (p *proc) running() bool {
	if p.exited == nil {
		return false
	}
	select {
	case <-p.exited:
		return false
	default:
		return true
	}
}

type extra struct {
	storageDSN string
	anchors    []string // first is written
	minEpoch   int64
	interval   string
	env        []string
}

func (fx *fixture) newProc(t *testing.T, name string, e extra) *proc {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	// D8: production keys live in OpenBao Transit; the processes reach the test's loopback Transit stub, which holds the same decision key as fx.keyFile
	args := []string{"serve", "--production", "--policy", fx.policy, "--gate-id", "mp-gate", "--decision-key-transit", fx.transit.URL, "--evaluation-authorizer-key-transit-key", "skgate-evaluation-authorizer", "--addr", addr, "--storage", "postgres", "--dsn", e.storageDSN,
		"--trust-bundle", fx.bundle, "--trust-root-key-file", fx.rootKeyFile, "--trust-state", filepath.Join(fx.dir, "trust-state-"+name+".json"), "--trust-genesis"}
	if len(e.anchors) > 0 {
		args = append(args, "--anchor-file", strings.Join(e.anchors, ","))
	}
	if e.minEpoch > 0 {
		args = append(args, "--min-epoch", fmt.Sprint(e.minEpoch))
	}
	if e.interval != "" {
		args = append(args, "--integrity-interval", e.interval)
	}
	p := &proc{t: t, fx: fx, name: name, addr: addr, args: args, env: append([]string{"SKGATE_TRANSIT_TOKEN=" + fx.transit.Token}, e.env...)}
	t.Cleanup(p.kill9)
	return p
}

// newFixture writes policy and key and evaluates one ALLOW decision through proc (so it lives in the database).
func newFixture(t *testing.T) *fixture { return newFixtureFor(t, digest) }

func newFixtureFor(t *testing.T, dg string) *fixture {
	t.Helper()
	dir := t.TempDir()
	fx := &fixture{dir: dir, digest: dg}
	evPriv, evKey := testutil.Key(t, "evidence-key")
	vePriv, veKey := testutil.KeyFor(t, "ve-key", attestation.PurposeEvaluationVerifier)
	bPriv, bKey := testutil.KeyFor(t, "builder-key", attestation.PurposeBuilder)
	fx.builderPriv = bPriv
	pol := map[string]any{
		"schema_version": "1.0.0", "name": "mp", "environments": []string{"production"},
		// every production invariant (require_evaluation, require_complete, require_tree_digest): production refuses a policy without them
		"assurance":    testutil.ProductionAssurance(),
		"evaluation":   testutil.ProductionEvaluationPolicy(),
		"signatures":   testutil.ProductionSignatures(),
		"capabilities": map[string]any{"deny": []string{"arbitrary_shell"}, "approval_required": []string{}},
		"provenance":   testutil.ProductionProvenance(),
		"risk":         map[string]any{"maximum": "medium"},
		"runtime":      map[string]any{"allowed_commands": []string{"echo", "sleep"}, "allowed_secrets": []string{}, "allow_workspace_write": false, "allow_network": false, "timeout_seconds": 30, "max_output_bytes": 4096},
	}
	fx.policy = filepath.Join(dir, "policy.json")
	b, _ := json.Marshal(pol)
	if err := os.WriteFile(fx.policy, b, 0o600); err != nil {
		t.Fatal(err)
	}
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	env, err := trustbundle.Sign(rootPriv, trustbundle.Bundle{Version: 1, IssuedAt: time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), ExpiresAt: time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339),
		TrustedKeys: []attestation.TrustedKey{evKey, veKey, bKey}})
	if err != nil {
		t.Fatal(err)
	}
	bb, _ := json.Marshal(env)
	fx.bundle = filepath.Join(dir, "trust-bundle.json")
	fx.rootKeyFile = filepath.Join(dir, "root.pub")
	if err := os.WriteFile(fx.bundle, bb, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fx.rootKeyFile, []byte(hex.EncodeToString(rootPub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fx.keyFile = filepath.Join(dir, "decision.key")
	pub := filepath.Join(dir, "decision.pub")
	if out, err := exec.Command(skgateBin, "keygen", "--out", fx.keyFile, "--pub-out", pub).CombinedOutput(); err != nil {
		t.Fatalf("keygen: %v\n%s", err, out)
	}
	pb, _ := os.ReadFile(pub)
	fx.pubHex = strings.TrimSpace(string(pb))
	kb, _ := os.ReadFile(fx.keyFile)
	seed, err := hex.DecodeString(strings.TrimSpace(string(kb)))
	if err != nil {
		t.Fatal(err)
	}
	fx.transit = transitstub.New()
	t.Cleanup(fx.transit.Close)
	fx.transit.AddKey("skgate-decision", ed25519.PrivateKey(seed))
	fx.transit.AddKey("skgate-evaluation-authorizer", nil)
	fx.evidence(t, evPriv, vePriv)
	return fx
}

var evidenceBody []byte

// mpTree is the tree digest the signed evidence carries (production requires one) and the verified evaluation is bound to.
const mpTree = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func (fx *fixture) evidence(t *testing.T, evPriv, vePriv ed25519.PrivateKey) {
	ev := testutil.Clean(fx.digest, time.Now())
	ev.Subject.TreeDigest = mpTree
	env := testutil.Sign(ev, evPriv, "evidence-key")
	ve := testutil.SignEvaluation(testutil.ProductionEvaluation(fx.digest, mpTree, time.Now(), "ve-key"), vePriv, "ve-key")
	body := map[string]any{"subject": map[string]any{"name": "mp", "version": "1.0.0", "digest": fx.digest}, "environment": "production",
		"evidence": map[string]any{"subject_digest": fx.digest, "security_evidence": env, "verified_evaluation": ve,
			"dsse_envelope": testutil.Provenance(fx.digest, fx.builderPriv, "builder-key")}}
	evidenceBody, _ = json.Marshal(body)
}

// evaluate stores an ALLOW decision via p and remembers its id.
func (fx *fixture) evaluate(t *testing.T, p *proc) {
	t.Helper()
	code, b := call(p, adminTok, "POST", "/api/v1/evaluate", json.RawMessage(evidenceBody))
	var d struct {
		DecisionID string `json:"decision_id"`
		Decision   string `json:"decision"`
	}
	if err := json.Unmarshal(b, &d); err != nil || code != 200 || d.Decision != "ALLOW" {
		t.Fatalf("evaluate: %d %s\n%s", code, b, p.logs.String())
	}
	fx.decID = d.DecisionID
}

var httpc = &http.Client{Timeout: 8 * time.Second}

// call makes one request; code 0 means a transport error (the body then holds the error text).
func call(p *proc, tok, method, path string, body any) (int, []byte) {
	var rd io.Reader
	if body != nil {
		if raw, ok := body.(json.RawMessage); ok {
			rd = bytes.NewReader(raw)
		} else {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
	}
	req, _ := http.NewRequest(method, p.base()+path, rd)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := httpc.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (fx *fixture) issue(t *testing.T, p *proc, run string, maxUses int) string {
	t.Helper()
	code, b := call(p, authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": fx.decID, "run_id": run, "commands": []string{"echo"}, "max_uses": maxUses})
	var r struct {
		AuthorizationID string `json:"authorization_id"`
	}
	if code != 201 && code != 200 || json.Unmarshal(b, &r) != nil {
		t.Fatalf("issue %s: %d %s", run, code, b)
	}
	return r.AuthorizationID
}

type consumeAnswer struct {
	Code    int
	Replay  bool
	Use     int
	ErrCode string
}

func consume(p *proc, authzID, run, attempt string) consumeAnswer {
	code, b := call(p, runnerTok, "POST", "/api/v1/execution-authorizations/"+authzID+"/consume",
		map[string]any{"run_id": run, "attempt_id": attempt, "artifact_digest": digest, "environment": "production"})
	a := consumeAnswer{Code: code}
	var m struct {
		Replay    bool   `json:"replay"`
		Use       int    `json:"use_number"`
		ErrorCode string `json:"code"`
		Error     struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(b, &m)
	a.Replay, a.Use, a.ErrCode = m.Replay, m.Use, m.ErrorCode
	if a.ErrCode == "" {
		a.ErrCode = m.Error.Code
	}
	if code == 0 {
		a.ErrCode = string(b)
	}
	return a
}

// conclusive: the answer is a definitive decision of skgate (success or a refusal), not a transport failure or a transient 5xx.
func (a consumeAnswer) conclusive() bool {
	return a.Code == 200 || (a.Code >= 400 && a.Code < 500)
}

// consumeUntilConclusive retries the SAME attempt id round-robin over the processes that are up until skgate answers definitively.
func consumeUntilConclusive(procs []*proc, start int, authzID, run, attempt string, within time.Duration) consumeAnswer {
	deadline := time.Now().Add(within)
	var last consumeAnswer
	for i := start; time.Now().Before(deadline); i++ {
		last = consume(procs[i%len(procs)], authzID, run, attempt)
		if last.conclusive() {
			return last
		}
		time.Sleep(100 * time.Millisecond)
	}
	return last
}

func attempt(prefix string, i int) string { return fmt.Sprintf("%s-%016d", prefix, i) }

func countRows(t testing.TB, db *sql.DB, q string, args ...any) int {
	var n int
	if err := db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// verifyStore runs `skgate store verify` against the database and returns its output and error.
func (fx *fixture) verifyStore(dbName string, anchors []string, minEpoch int64) (string, error) {
	args := []string{"store", "verify", "--dsn", dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), dbName), "--public-key", fx.pubHex, "--min-epoch", fmt.Sprint(minEpoch)}
	if len(anchors) > 0 {
		args = append(args, "--anchor-file", strings.Join(anchors, ","))
	}
	out, err := exec.Command(skgateBin, args...).CombinedOutput()
	return string(out), err
}

// cluster starts n processes on one database and returns them (all ready).
func (fx *fixture) cluster(t *testing.T, n int, dsn string, anchorDir string, interval string, env ...string) []*proc {
	t.Helper()
	var files []string
	for i := 0; i < n; i++ {
		files = append(files, filepath.Join(anchorDir, fmt.Sprintf("anchors-%d.jsonl", i)))
	}
	var ps []*proc
	for i := 0; i < n; i++ {
		order := append([]string{files[i]}, append(append([]string{}, files[:i]...), files[i+1:]...)...)
		ps = append(ps, fx.newProc(t, fmt.Sprintf("skgate-%d", i), extra{storageDSN: dsn, anchors: order, interval: interval, env: env}))
	}
	// the first one migrates; start it alone, then the others race on a migrated schema
	ps[0].mustStart()
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for _, p := range ps[1:] {
		wg.Add(1)
		go func(p *proc) { defer wg.Done(); errs <- p.start() }(p)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return ps
}
