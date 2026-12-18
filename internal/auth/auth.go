package auth

import (
	"crypto"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type Role string

const (
	RoleAdmin            Role = "admin"
	RoleSecurityReviewer Role = "security-reviewer"
	RoleEvaluator        Role = "evaluator"
	RolePromoter         Role = "promoter"
	RoleAuditor          Role = "auditor"
	RoleViewer           Role = "viewer"
	// RoleAuthorizer may issue execution authorizations (POST /api/v1/execution-authorizations); it cannot evaluate, revoke or promote.
	RoleAuthorizer Role = "authorizer"
	// RoleRunner is the runtime (skrun): it may consume authorizations and read signed status answers, nothing else.
	RoleRunner Role = "runner"
	// RoleEvaluationIssuer may request single-use evaluation execution authorizations in assurance mode (POST /api/v1/evaluation-authorizations).
	// It cannot evaluate, issue production execution authorizations, revoke or promote, and the production authorizer cannot issue evaluations.
	RoleEvaluationIssuer Role = "evaluation-issuer"
)

type JWTHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

type JWTClaims struct {
	Issuer    string `json:"iss"`
	Subject   string `json:"sub"`
	Audience  string `json:"aud"`
	Expiry    int64  `json:"exp"`
	NotBefore int64  `json:"nbf"`
	IssuedAt  int64  `json:"iat"`
	Role      Role   `json:"role"`
	Roles     []Role `json:"roles,omitempty"`
	// Tenant binds the caller to one tenant: every revocation, quarantine and promotion it makes is scoped to that tenant, and it sees or acts on
	// no record or decision of another tenant. Absent: an operator principal, not bound to a tenant.
	Tenant string `json:"tenant,omitempty"`
}

type Authenticator struct {
	apiTokens        map[string]Role
	hmacSecret       []byte
	rsaKeys          map[string]*rsa.PublicKey
	ExpectedIssuer   string
	ExpectedAudience string
	ClockSkewLeeway  time.Duration
}

func NewAuthenticator(token string, secret []byte) *Authenticator {
	tokens := make(map[string]Role)
	if token != "" {
		tokens[token] = RoleAdmin
	}
	return &Authenticator{
		apiTokens:       tokens,
		hmacSecret:      secret,
		rsaKeys:         make(map[string]*rsa.PublicKey),
		ClockSkewLeeway: 60 * time.Second,
	}
}

func (a *Authenticator) WithIssuer(issuer string) *Authenticator {
	a.ExpectedIssuer = issuer
	return a
}

func (a *Authenticator) WithAudience(audience string) *Authenticator {
	a.ExpectedAudience = audience
	return a
}

func (a *Authenticator) WithJWKS(jwks *JWKSKeySet) *Authenticator {
	if jwks != nil {
		for kid, key := range jwks.Keys() {
			a.rsaKeys[kid] = key
		}
	}
	return a
}

func (a *Authenticator) ValidateReadiness() error {
	if len(a.apiTokens) == 0 && len(a.hmacSecret) == 0 && len(a.rsaKeys) == 0 {
		return errors.New("no auth mechanisms (API tokens, HMAC secret, or RSA/JWKS keys) configured")
	}
	return nil
}

// matchAPIToken compares the presented token with EVERY registered token in constant time (crypto/subtle over fixed-size digests, no early
// exit, no map lookup keyed by the secret), so neither the position of the first differing byte nor the length of a registered token leaks
// through timing.
func (a *Authenticator) matchAPIToken(token string) (Role, bool) {
	presented := sha256.Sum256([]byte(token))
	var found Role
	match := 0
	for registered, role := range a.apiTokens {
		sum := sha256.Sum256([]byte(registered))
		if subtle.ConstantTimeCompare(presented[:], sum[:]) == 1 {
			found = role
			match = 1
		}
	}
	return found, match == 1
}

func (a *Authenticator) RegisterAPIToken(token string, role Role) {
	a.apiTokens[token] = role
}

func (a *Authenticator) RegisterRSAPublicKey(kid string, pubKey *rsa.PublicKey) {
	a.rsaKeys[kid] = pubKey
}

// Principal is the authenticated caller: the only source of identities written to audit records (revoked_by, promoted_by, quarantined_by,
// requested_by, the requester of an approval check). Nothing in a request body can set or override it.
type Principal struct {
	Subject string
	Role    Role
	// Tenant is the tenant the principal is bound to (JWT claim "tenant"); "" for static API tokens and untenanted JWTs.
	Tenant string
}

// tenantPattern is the shape of a tenant identifier carried by a JWT.
var tenantPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// TokenSubject is the audit identity of a static API token: a short fingerprint, never the token itself.
func TokenSubject(token string) string {
	sum := sha256.Sum256([]byte(token))
	return "token:" + hex.EncodeToString(sum[:6])
}

func (a *Authenticator) Authenticate(authHeader string) (Role, error) {
	p, err := a.AuthenticatePrincipal(authHeader)
	return p.Role, err
}

// AuthenticatePrincipal verifies the Authorization header and returns who the caller is and which role they hold.
func (a *Authenticator) AuthenticatePrincipal(authHeader string) (Principal, error) {
	if authHeader == "" {
		return Principal{}, errors.New("missing authorization header")
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return Principal{}, errors.New("invalid authorization header format")
	}
	token := parts[1]

	// 1. Check if token matches static API token
	if role, ok := a.matchAPIToken(token); ok {
		return Principal{Subject: TokenSubject(token), Role: role}, nil
	}

	// 2. Try parsing as OIDC JWT token
	claims, err := a.ParseJWT(token)
	if err == nil {
		if strings.TrimSpace(claims.Subject) == "" {
			return Principal{}, errors.New("token has no subject: no identity to attribute the action to")
		}
		role := RoleViewer
		if claims.Role != "" {
			role = claims.Role
		} else if len(claims.Roles) > 0 {
			role = claims.Roles[0]
		}
		if claims.Tenant != "" && !tenantPattern.MatchString(claims.Tenant) {
			return Principal{}, errors.New("token carries a malformed tenant claim")
		}
		return Principal{Subject: "jwt:" + claims.Subject, Role: role, Tenant: claims.Tenant}, nil
	}

	return Principal{}, fmt.Errorf("authentication failed: %w", err)
}

func (a *Authenticator) ParseJWT(tokenStr string) (*JWTClaims, error) {
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid jwt format")
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("decode header failed")
	}
	var header JWTHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, errors.New("unmarshal header failed")
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("decode claims failed")
	}
	var claims JWTClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return nil, errors.New("unmarshal claims failed")
	}

	now := time.Now()
	leewaySec := int64(a.ClockSkewLeeway.Seconds())

	if claims.Expiry > 0 && now.Unix() > claims.Expiry+leewaySec {
		return nil, errors.New("token expired")
	}
	if claims.NotBefore > 0 && now.Unix() < claims.NotBefore-leewaySec {
		return nil, errors.New("token not active")
	}

	// OIDC Claim Validation: Issuer & Audience
	if a.ExpectedIssuer != "" && claims.Issuer != a.ExpectedIssuer {
		return nil, fmt.Errorf("token issuer %q does not match expected issuer %q", claims.Issuer, a.ExpectedIssuer)
	}
	if a.ExpectedAudience != "" && claims.Audience != a.ExpectedAudience {
		return nil, fmt.Errorf("token audience %q does not match expected audience %q", claims.Audience, a.ExpectedAudience)
	}

	signedData := parts[0] + "." + parts[1]
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, errors.New("decode signature failed")
	}

	switch header.Alg {
	case "HS256":
		if len(a.hmacSecret) == 0 {
			return nil, errors.New("hmac secret not configured")
		}
		mac := hmac.New(sha256.New, a.hmacSecret)
		mac.Write([]byte(signedData))
		expected := mac.Sum(nil)
		if !hmac.Equal(sigBytes, expected) {
			return nil, errors.New("invalid hmac signature")
		}
	case "RS256":
		pubKey, ok := a.rsaKeys[header.Kid]
		if !ok {
			// Try default key if kid not set
			for _, k := range a.rsaKeys {
				pubKey = k
				break
			}
		}
		if pubKey == nil {
			return nil, errors.New("rsa key not found")
		}
		h := sha256.Sum256([]byte(signedData))
		if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, h[:], sigBytes); err != nil {
			return nil, fmt.Errorf("invalid rsa signature: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported algorithm: %s", header.Alg)
	}

	return &claims, nil
}

func HasPermission(userRole Role, requiredRole Role) bool {
	if userRole == RoleAdmin {
		return true
	}
	if userRole == requiredRole {
		return true
	}
	if userRole == RoleSecurityReviewer && (requiredRole == RoleEvaluator || requiredRole == RolePromoter || requiredRole == RoleAuditor || requiredRole == RoleViewer) {
		return true
	}
	if requiredRole == RoleViewer {
		return true
	}
	return false
}
