package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/domehahn/skgate/internal/contract"
)

// signerFlags select where the decision key (and the evaluation-authorizer key) lives: a hex key file (non-production only, decision D8) or an
// OpenBao/Vault Transit key. The Transit token is read from SKGATE_TRANSIT_TOKEN or --transit-token-file, never from a command-line argument.
type signerFlags struct {
	keyFile          string
	transitAddr      string
	transitMount     string
	transitKey       string
	transitTokenFile string
	transitCAFile    string
	evalKeyFile      string
	evalTransitKey   string
}

func (f *signerFlags) register(fs *flag.FlagSet, withEval bool) {
	fs.StringVar(&f.keyFile, "decision-key-file", os.Getenv("SKGATE_DECISION_KEY_FILE"), "hex Ed25519 private key that signs ALLOW decisions (Decision Contract v1); refused with --production (use --decision-key-transit)")
	fs.StringVar(&f.transitAddr, "decision-key-transit", os.Getenv("SKGATE_DECISION_KEY_TRANSIT"), "OpenBao/Vault address whose Transit engine holds the decision key (https; http only to loopback); required with --production")
	fs.StringVar(&f.transitMount, "transit-mount", getEnvOrDefault("SKGATE_TRANSIT_MOUNT", "transit"), "Transit secrets engine mount path")
	fs.StringVar(&f.transitKey, "decision-key-transit-key", getEnvOrDefault("SKGATE_DECISION_KEY_TRANSIT_KEY", "skgate-decision"), "name of the ed25519 Transit key that signs decisions")
	fs.StringVar(&f.transitTokenFile, "transit-token-file", os.Getenv("SKGATE_TRANSIT_TOKEN_FILE"), "file holding the OpenBao token (default: $SKGATE_TRANSIT_TOKEN)")
	fs.StringVar(&f.transitCAFile, "transit-ca-file", os.Getenv("SKGATE_TRANSIT_CA_FILE"), "PEM CA bundle that verifies the OpenBao server certificate (default: system roots)")
	if withEval {
		fs.StringVar(&f.evalKeyFile, "evaluation-authorizer-key-file", os.Getenv("SKGATE_EVALUATION_AUTHORIZER_KEY_FILE"), "hex Ed25519 private key that signs Evaluation Authorizations (assurance mode, policy.evaluation); must differ from the decision key; refused with --production")
		fs.StringVar(&f.evalTransitKey, "evaluation-authorizer-key-transit-key", os.Getenv("SKGATE_EVALUATION_AUTHORIZER_KEY_TRANSIT_KEY"), "name of the ed25519 Transit key (at --decision-key-transit) that signs Evaluation Authorizations")
	}
}

func (f signerFlags) transitClient() (*http.Client, error) {
	c := &http.Client{Timeout: 10 * time.Second}
	if f.transitCAFile == "" {
		return c, nil
	}
	pem, err := os.ReadFile(f.transitCAFile)
	if err != nil {
		return nil, fmt.Errorf("--transit-ca-file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("--transit-ca-file holds no PEM certificate")
	}
	c.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}, Proxy: http.ProxyFromEnvironment}
	return c, nil
}

func (f signerFlags) transitToken() (string, error) {
	if f.transitTokenFile != "" {
		st, err := os.Stat(f.transitTokenFile)
		if err != nil {
			return "", fmt.Errorf("--transit-token-file: %w", err)
		}
		if st.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("--transit-token-file %s must not be readable by group or others (mode %o)", f.transitTokenFile, st.Mode().Perm())
		}
		b, err := os.ReadFile(f.transitTokenFile)
		if err != nil {
			return "", fmt.Errorf("--transit-token-file: %w", err)
		}
		return strings.TrimSpace(string(b)), nil
	}
	if t := os.Getenv("SKGATE_TRANSIT_TOKEN"); t != "" {
		return t, nil
	}
	return "", errors.New("--decision-key-transit needs a token: SKGATE_TRANSIT_TOKEN or --transit-token-file")
}

func (f signerFlags) transitSigner(key, issuer string) (*contract.Signer, error) {
	tok, err := f.transitToken()
	if err != nil {
		return nil, err
	}
	client, err := f.transitClient()
	if err != nil {
		return nil, err
	}
	ks, err := contract.NewTransitKeySigner(contract.TransitConfig{Addr: f.transitAddr, Mount: f.transitMount, Key: key, Token: tok, Client: client})
	if err != nil {
		return nil, err
	}
	return contract.NewSignerFrom(ks, issuer)
}

// decisionSigner returns the decision signer the flags name, or nil when none is configured.
func (f signerFlags) decisionSigner() (*contract.Signer, error) {
	switch {
	case f.keyFile != "" && f.transitAddr != "":
		return nil, errors.New("give either --decision-key-file or --decision-key-transit, not both")
	case f.transitAddr != "":
		return f.transitSigner(f.transitKey, "")
	case f.keyFile != "":
		return contract.LoadSigner(f.keyFile, "")
	}
	return nil, nil
}

// evaluationSigner returns the evaluation-authorizer signer the flags name, or nil when none is configured.
func (f signerFlags) evaluationSigner() (*contract.Signer, error) {
	const issuer = "skgate-evaluation-authorizer"
	switch {
	case f.evalKeyFile != "" && f.evalTransitKey != "":
		return nil, errors.New("give either --evaluation-authorizer-key-file or --evaluation-authorizer-key-transit-key, not both")
	case f.evalTransitKey != "":
		if f.transitAddr == "" {
			return nil, errors.New("--evaluation-authorizer-key-transit-key needs --decision-key-transit (the OpenBao address)")
		}
		return f.transitSigner(f.evalTransitKey, issuer)
	case f.evalKeyFile != "":
		return contract.LoadSigner(f.evalKeyFile, issuer)
	}
	return nil, nil
}

// requireCustody enforces decision D8 in production mode: a signing key must live in a key custody service (OpenBao Transit), never in a file.
func requireCustody(s *contract.Signer, what, flagHint string) error {
	if s != nil && s.Custody() != contract.CustodyTransit {
		return fmt.Errorf("--production refuses a %s key with custody %q: production keys live in OpenBao Transit (decision D8); use %s", what, s.Custody(), flagHint)
	}
	return nil
}

// errFileKeyInProduction is refused before the file is even read: production never loads a key file (decision D8).
func errFileKeyInProduction(what, flagHint string) error {
	return fmt.Errorf("--production refuses a file-based %s key: production keys live in OpenBao Transit (decision D8); use %s", what, flagHint)
}

var gateIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// checkGateID validates --gate-id. Production requires one (it is signed into every v1.1 decision and every revocation feed).
func checkGateID(id string, production bool) error {
	if id == "" {
		if production {
			return errors.New("--production requires --gate-id (or SKGATE_GATE_ID): the gate identity is signed into every decision (Decision Contract v1.1) and the revocation feed")
		}
		return nil
	}
	if !gateIDPattern.MatchString(id) {
		return fmt.Errorf("--gate-id %q: 1-64 characters of a-z, 0-9, '.', '_', '-', starting with a letter or digit", id)
	}
	return nil
}
