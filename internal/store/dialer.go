package store

import (
	"context"
	"database/sql"
	"net"
	"os"
	"time"

	"github.com/lib/pq"
)

// DefaultDBIOTimeout bounds one network read or write to the database. lib/pq has no socket timeouts: against a database that stopped answering
// without closing the connection (a paused container, a firewall that drops packets, a failed-over host) a request would otherwise wait for the
// kernel's TCP give-up (minutes) and a handful of them would exhaust the pool. A Read happens only while a query awaits its answer, so an idle
// pooled connection is not affected. The outcome of a transaction cut off this way is unknown to the caller, which is why consumption is
// idempotent per attempt id: the runtime retries the same attempt.
const DefaultDBIOTimeout = 30 * time.Second

// ioTimeout is SKGATE_DB_IO_TIMEOUT (a Go duration), else DefaultDBIOTimeout.
func ioTimeout() time.Duration {
	if v := os.Getenv("SKGATE_DB_IO_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return DefaultDBIOTimeout
}

type deadlineConn struct {
	net.Conn
	timeout time.Duration
}

func (c deadlineConn) Read(p []byte) (int, error) {
	_ = c.Conn.SetReadDeadline(time.Now().Add(c.timeout))
	return c.Conn.Read(p)
}

func (c deadlineConn) Write(p []byte) (int, error) {
	_ = c.Conn.SetWriteDeadline(time.Now().Add(c.timeout))
	return c.Conn.Write(p)
}

type timeoutDialer struct {
	d       net.Dialer
	timeout time.Duration
}

func (t timeoutDialer) wrap(c net.Conn, err error) (net.Conn, error) {
	if err != nil {
		return nil, err
	}
	return deadlineConn{Conn: c, timeout: t.timeout}, nil
}

func (t timeoutDialer) Dial(network, address string) (net.Conn, error) {
	return t.wrap(t.d.Dial(network, address))
}

func (t timeoutDialer) DialTimeout(network, address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return t.DialContext(ctx, network, address)
}

func (t timeoutDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return t.wrap(t.d.DialContext(ctx, network, address))
}

// openDB opens the PostgreSQL pool with socket deadlines and TCP keepalives.
func openDB(dsn string) (*sql.DB, error) {
	c, err := pq.NewConnector(dsn)
	if err != nil {
		return nil, err
	}
	c.Dialer(timeoutDialer{d: net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}, timeout: ioTimeout()})
	return sql.OpenDB(c), nil
}
