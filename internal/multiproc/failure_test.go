package multiproc

import (
	"database/sql"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tcpProxy sits between the skgate processes and PostgreSQL so a test can cut the network without touching the database.
type tcpProxy struct {
	ln     net.Listener
	target string
	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	down   atomic.Bool // refuse and reset
	hang   atomic.Bool // accept and keep connections, but forward nothing (a partition that drops packets)
}

func newProxy(t *testing.T, target string) *tcpProxy {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{ln: ln, target: target, conns: map[net.Conn]struct{}{}}
	go p.loop()
	t.Cleanup(func() { _ = ln.Close(); p.sever() })
	return p
}

func (p *tcpProxy) addr() string { return p.ln.Addr().String() }

func (p *tcpProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}

// sever resets every established connection.
func (p *tcpProxy) sever() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
		_ = c.Close()
		delete(p.conns, c)
	}
}

func (p *tcpProxy) loop() {
	for {
		c, err := p.ln.Accept()
		if err != nil {
			return
		}
		if p.down.Load() {
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = c.Close()
			continue
		}
		up, err := net.DialTimeout("tcp", p.target, 2*time.Second)
		if err != nil {
			_ = c.Close()
			continue
		}
		p.track(c)
		p.track(up)
		go p.pipe(c, up)
		go p.pipe(up, c)
	}
}

func (p *tcpProxy) pipe(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			for p.hang.Load() { // data is held back, not dropped: the peer sees silence
				time.Sleep(20 * time.Millisecond)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				break
			}
		}
		if err != nil {
			break
		}
	}
	_ = dst.Close()
	_ = src.Close()
}

var _ = io.EOF

// hammer runs clients that each consume their own authorization with unique attempt ids, retrying inconclusive answers, while chaos() runs.
// Per authorization exactly one attempt must succeed; every authorization must be consumed exactly once in the database.
func hammer(t *testing.T, fx *fixture, ps []*proc, d *sql.DB, runs, clients int, chaos func(), within time.Duration) {
	t.Helper()
	ids := make([]string, runs)
	for r := range ids {
		for try := 0; try < 100 && ids[r] == ""; try++ {
			code, b := call(ps[try%len(ps)], authzTok, "POST", "/api/v1/execution-authorizations", map[string]any{"decision_id": fx.decID, "run_id": fmt.Sprintf("run-h-%d", r), "commands": []string{"echo"}})
			if code == 201 || code == 200 {
				ids[r] = extractID(string(b))
			}
			time.Sleep(50 * time.Millisecond)
		}
		if ids[r] == "" {
			t.Fatal("could not issue an authorization")
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	successes := make([]map[string]bool, runs)
	for r := range successes {
		successes[r] = map[string]bool{}
	}
	start := make(chan struct{})
	for r := 0; r < runs; r++ {
		for c := 0; c < clients; c++ {
			wg.Add(1)
			go func(r, c int) {
				defer wg.Done()
				<-start
				at := attempt(fmt.Sprintf("h%d", r), c)
				a := consumeUntilConclusive(ps, r+c, ids[r], fmt.Sprintf("run-h-%d", r), at, within)
				switch a.Code {
				case 200:
					mu.Lock()
					successes[r][at] = true
					mu.Unlock()
				case 409:
				default:
					t.Errorf("run %d client %d: no definitive answer within %s: %+v", r, c, within, a)
				}
			}(r, c)
		}
	}
	close(start)
	if chaos != nil {
		chaos()
	}
	wg.Wait()
	for r := 0; r < runs; r++ {
		if len(successes[r]) != 1 {
			t.Fatalf("authorization %d: %d attempts succeeded: %v", r, len(successes[r]), successes[r])
		}
		var n int
		var at string
		if err := d.QueryRow("SELECT COUNT(*), COALESCE(MAX(attempt_id),'') FROM authorization_consumptions WHERE authorization_id = $1", ids[r]).Scan(&n, &at); err != nil {
			t.Fatal(err)
		}
		if n != 1 || !successes[r][at] {
			t.Fatalf("authorization %d: database has %d consumption(s), attempt %q, successes %v", r, n, at, successes[r])
		}
	}
}

func clusterVia(t *testing.T, fx *fixture, dsn string, env ...string) []*proc {
	return fx.cluster(t, 3, dsn, t.TempDir(), "", env...)
}

// The network between the processes and the database is reset and refused for a while, then comes back.
func TestNetworkLossBetweenProcessesAndDatabase(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	px := newProxy(t, fmt.Sprintf("127.0.0.1:%d", pgPort))
	ps := clusterVia(t, fx, dsnVia(px.addr(), db), "SKGATE_DB_IO_TIMEOUT=3s")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	hammer(t, fx, ps, d, 6, 10, func() {
		for i := 0; i < 3; i++ {
			time.Sleep(60 * time.Millisecond)
			px.down.Store(true)
			px.sever()
			time.Sleep(700 * time.Millisecond)
			px.down.Store(false)
		}
	}, 60*time.Second)
	// processes recovered without a restart
	for i, p := range ps {
		if !p.running() {
			t.Fatalf("process %d died", i)
		}
		if code, _ := call(p, runnerTok, "GET", "/readyz", nil); code != 200 {
			t.Fatalf("process %d is not ready after the network came back: %d", i, code)
		}
	}
	if out, err := fx.verifyStore(db, nil, 0); err != nil {
		t.Fatalf("store verify: %v\n%s", err, out)
	}
}

// A partition that silently drops packets (nothing is reset): requests must fail within the socket deadline instead of hanging for minutes, the
// processes must recover afterwards, and nothing may be consumed twice.
func TestSilentPartitionTimesOutAndRecovers(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	px := newProxy(t, fmt.Sprintf("127.0.0.1:%d", pgPort))
	ps := clusterVia(t, fx, dsnVia(px.addr(), db), "SKGATE_DB_IO_TIMEOUT=2s")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	id := fx.issue(t, ps[0], "run-part", 1)

	px.hang.Store(true)
	began := time.Now()
	a := consume(ps[1], id, "run-part", attempt("part", 1))
	took := time.Since(began)
	if a.Code == 200 || a.conclusive() {
		t.Fatalf("answered during a partition: %+v", a)
	}
	// the client's own timeout is 8s; skgate must have answered (503) on its own socket deadline before that
	if a.Code != 503 || took > 7*time.Second {
		t.Fatalf("during the partition: %+v after %s (want a 503 within the 2s socket deadline, not a client timeout)", a, took)
	}
	px.hang.Store(false)
	px.sever()
	// afterwards the same attempt id works, on any process
	got := consumeUntilConclusive(ps, 0, id, "run-part", attempt("part", 1), 30*time.Second)
	if got.Code != 200 {
		t.Fatalf("after the partition: %+v", got)
	}
	if n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions WHERE authorization_id = $1", id); n != 1 {
		t.Fatalf("%d consumptions", n)
	}
}

// The database container is paused (frozen, sockets stay open: the worst case for a client) and later resumed.
func TestPausedDatabaseContainer(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	ps := clusterVia(t, fx, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), "SKGATE_DB_IO_TIMEOUT=2s")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	defer func() { _, _ = docker("unpause", pgName) }()
	hammer(t, fx, ps, d, 4, 8, func() {
		time.Sleep(80 * time.Millisecond)
		if out, err := docker("pause", pgName); err != nil {
			t.Errorf("docker pause: %s", out)
		}
		time.Sleep(5 * time.Second)
		if out, err := docker("unpause", pgName); err != nil {
			t.Errorf("docker unpause: %s", out)
		}
	}, 90*time.Second)
	for i, p := range ps {
		if code, _ := call(p, runnerTok, "GET", "/readyz", nil); code != 200 {
			t.Fatalf("process %d not ready after unpause: %d", i, code)
		}
	}
}

// The database server restarts (docker restart: a real shutdown and crash-safe start) while clients consume.
func TestDatabaseRestartMidLoad(t *testing.T) {
	setup(t)
	db := newDB(t)
	fx := newFixture(t)
	ps := clusterVia(t, fx, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), "SKGATE_DB_IO_TIMEOUT=5s")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	hammer(t, fx, ps, d, 4, 8, func() {
		time.Sleep(100 * time.Millisecond)
		if out, err := docker("restart", "-t", "5", pgName); err != nil {
			t.Errorf("docker restart: %s", out)
		}
	}, 120*time.Second)
	// the pool of `d` and of the processes reconnected on their own; the state written before the restart is there
	if n := countRows(t, d, "SELECT COUNT(*) FROM authorization_consumptions"); n != 4 {
		t.Fatalf("%d consumptions after the restart, want 4", n)
	}
	for i, p := range ps {
		if code, _ := call(p, runnerTok, "GET", "/readyz", nil); code != 200 {
			t.Fatalf("process %d not ready after the restart: %d", i, code)
		}
	}
	if out, err := fx.verifyStore(db, nil, 0); err != nil {
		t.Fatalf("store verify: %v\n%s", err, out)
	}
}

// The database container is cut off the docker network and reconnected.
func TestDatabaseNetworkDisconnect(t *testing.T) {
	setup(t)
	if out, err := docker("network", "disconnect", "bridge", pgName); err != nil {
		t.Skipf("SKIPPED: docker network disconnect is not possible here: %s", out)
	}
	if out, err := docker("network", "connect", "bridge", pgName); err != nil {
		t.Fatalf("could not reconnect: %s", out)
	}
	db := newDB(t)
	fx := newFixture(t)
	ps := clusterVia(t, fx, dsnVia(fmt.Sprintf("127.0.0.1:%d", pgPort), db), "SKGATE_DB_IO_TIMEOUT=3s")
	fx.evaluate(t, ps[0])
	d := openDB(t, db)
	defer func() { _, _ = docker("network", "connect", "bridge", pgName) }()
	hammer(t, fx, ps, d, 3, 8, func() {
		time.Sleep(80 * time.Millisecond)
		if out, err := docker("network", "disconnect", "bridge", pgName); err != nil {
			t.Errorf("disconnect: %s", out)
		}
		time.Sleep(4 * time.Second)
		if out, err := docker("network", "connect", "bridge", pgName); err != nil {
			t.Errorf("connect: %s", out)
		}
	}, 120*time.Second)
}
