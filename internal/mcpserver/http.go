package mcpserver

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var validRequestIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

// HTTPOptions configures the Streamable HTTP server and its security middleware.
type HTTPOptions struct {
	ListenAddr   string
	Endpoint     string
	AuthToken    string
	AllowNoAuth  bool
	AllowedHosts []string
	Version      string
	HostCount    int
}

// NewHTTPHandler builds the secured HTTP mux serving /healthz and the MCP Streamable HTTP endpoint.
func NewHTTPHandler(server *mcp.Server, opts HTTPOptions) (http.Handler, error) {
	if opts.Endpoint == "" {
		opts.Endpoint = "/mcp"
	}
	if !strings.HasPrefix(opts.Endpoint, "/") {
		return nil, fmt.Errorf("endpoint %q must start with '/'", opts.Endpoint)
	}
	if opts.AuthToken == "" {
		if !opts.AllowNoAuth {
			return nil, fmt.Errorf("MCP_AUTH_TOKEN / --auth-token is required for HTTP transport (pass --allow-no-auth only on loopback)")
		}
		if !isLoopbackListenAddr(opts.ListenAddr) {
			return nil, fmt.Errorf("--allow-no-auth is permitted only when listening on loopback (127.0.0.1, ::1, or localhost), got %q", opts.ListenAddr)
		}
	}

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(_ *http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                  true,
			MaxRequestBodyBytes:        4 * 1024 * 1024,
			DisableLocalhostProtection: len(opts.AllowedHosts) > 0,
		},
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeJSONError(w, http.StatusMethodNotAllowed, -32000, "Method not allowed")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status":     "ok",
			"service":    "mcp-ssh-server",
			"version":    opts.Version,
			"transport":  "streamable-http",
			"hosts":      opts.HostCount,
			"auth":       opts.AuthToken != "",
			"checked_at": time.Now().UTC().Format(time.RFC3339),
		})
	})

	protectedMCP := withRequestID(
		withHostValidation(opts.AllowedHosts,
			withBearerAuth(opts.AuthToken, opts.AllowNoAuth, mcpHandler),
		),
	)
	mux.Handle(opts.Endpoint, protectedMCP)

	return mux, nil
}

func isLoopbackListenAddr(listenAddr string) bool {
	if listenAddr == "" {
		return false
	}
	host := listenAddr
	if h, _, err := net.SplitHostPort(listenAddr); err == nil {
		host = h
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func withRequestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-Id")
		if !validRequestIDRe.MatchString(reqID) {
			b := make([]byte, 8)
			_, _ = rand.Read(b)
			reqID = hex.EncodeToString(b)
		}
		w.Header().Set("X-Request-Id", reqID)
		ctx := WithRequestID(r.Context(), reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func withHostValidation(allowedHosts []string, next http.Handler) http.Handler {
	if len(allowedHosts) == 0 {
		return next
	}
	allowed := make(map[string]bool, len(allowedHosts))
	for _, h := range allowedHosts {
		clean := strings.TrimSpace(strings.ToLower(h))
		if clean != "" {
			allowed[clean] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqHost := strings.ToLower(strings.TrimSpace(r.Host))
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		reqHost = strings.Trim(reqHost, "[]")
		if !allowed[reqHost] {
			writeJSONError(w, http.StatusForbidden, -32002, "Host header is not allowed")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func withBearerAuth(expectedToken string, allowNoAuth bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if expectedToken == "" && allowNoAuth {
			next.ServeHTTP(w, r)
			return
		}
		authHeader := r.Header.Get("Authorization")
		supplied := ""
		if len(authHeader) > 7 && strings.EqualFold(authHeader[:7], "Bearer ") {
			supplied = strings.TrimSpace(authHeader[7:])
		}
		if supplied != "" && expectedToken != "" &&
			len(supplied) == len(expectedToken) &&
			subtle.ConstantTimeCompare([]byte(supplied), []byte(expectedToken)) == 1 {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("WWW-Authenticate", `Bearer realm="mcp-ssh-server"`)
		writeJSONError(w, http.StatusUnauthorized, -32001, "Unauthorized")
	})
}

func writeJSONError(w http.ResponseWriter, status int, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"jsonrpc": "2.0",
		"error": map[string]any{
			"code":    code,
			"message": msg,
		},
		"id": nil,
	})
}
