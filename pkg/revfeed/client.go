package revfeed

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// maxResponse bounds a feed page answer.
const maxResponse = 8 << 20

// maxPages bounds one Sync (MaxPage events each).
const maxPages = 1000

// Client fetches and verifies the feed of one gate. It never trusts an answer it has not verified, and it does not persist state: the caller saves
// the State that Sync returns (SaveState) and keeps the previous one when Sync fails.
type Client struct {
	// BaseURL of skgate, e.g. https://skgate.example (no trailing path).
	BaseURL string
	// Token is the bearer token (a principal without a tenant: the feed covers every tenant).
	Token string
	// HTTPClient defaults to http.DefaultClient.
	HTTPClient *http.Client
	// Options are the verification expectations (PublicKey and GateID are required; Nonce and Now are set per request).
	Options Options
}

type feedResponse struct {
	SignedFeed Envelope `json:"signed_feed"`
}

// Fetch asks for the page after st.Head and verifies it.
func (c Client) Fetch(ctx context.Context, st State) (State, Feed, error) {
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return st, Feed{}, err
	}
	nonce := hex.EncodeToString(nb)
	u, err := url.Parse(strings.TrimRight(c.BaseURL, "/") + "/api/v1/revocations/feed")
	if err != nil {
		return st, Feed{}, err
	}
	q := u.Query()
	q.Set("since", strconv.FormatUint(st.Head, 10))
	q.Set("nonce", nonce)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return st, Feed{}, err
	}
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return st, Feed{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return st, Feed{}, err
	}
	if len(body) > maxResponse {
		return st, Feed{}, fmt.Errorf("%w: answer too large", ErrMalformed)
	}
	if resp.StatusCode == http.StatusConflict {
		// the gate's head is behind the sequence we hold: a restored or replaced ledger, never accepted silently
		return st, Feed{}, fmt.Errorf("%w: the gate is behind sequence %d", ErrRollback, st.Head)
	}
	if resp.StatusCode != http.StatusOK {
		return st, Feed{}, fmt.Errorf("revfeed: feed answered HTTP %d", resp.StatusCode)
	}
	var fr feedResponse
	if err := json.Unmarshal(body, &fr); err != nil {
		return st, Feed{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	opt := c.Options
	opt.Nonce = nonce
	return Verify(fr.SignedFeed, st, opt)
}

// Sync fetches pages until the state reaches the gate's head. On error it returns the input state unchanged.
func (c Client) Sync(ctx context.Context, st State) (State, error) {
	cur := st
	for i := 0; i < maxPages; i++ {
		next, f, err := c.Fetch(ctx, cur)
		if err != nil {
			return st, err
		}
		cur = next
		if f.Through == f.Head {
			return cur, nil
		}
	}
	return st, errors.New("revfeed: too many pages")
}

// LoadState reads a state saved by SaveState; a missing file is the zero State.
func LoadState(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{Records: map[string]Record{}}, nil
	}
	if err != nil {
		return State{}, err
	}
	var st State
	if err := json.Unmarshal(b, &st); err != nil {
		return State{}, fmt.Errorf("revfeed: state %s: %w", path, err)
	}
	if st.Records == nil {
		st.Records = map[string]Record{}
	}
	return st, nil
}

// SaveState writes st atomically (temporary file, fsync, rename) with mode 0600.
func SaveState(path string, st State) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".revfeed-state-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
