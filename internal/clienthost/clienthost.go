// Package clienthost runs the local HTTP server an authorization code client
// needs: the redirect endpoint and, for a client ID metadata document (CIMD)
// client, the document itself, optionally behind a cloudflared quick tunnel.
package clienthost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/thiskevinwang/oauth_harness/internal/tunnel"
)

// Paths the server answers.
const (
	MetadataPath = "/oauth-client.json"
	CallbackPath = "/callback"
)

// Server serves the metadata document and receives redirects.
type Server struct {
	ln        net.Listener
	srv       *http.Server
	callbacks chan url.Values

	mu     sync.Mutex
	doc    []byte
	tunnel *tunnel.Tunnel
}

// Listen starts serving on addr, such as "127.0.0.1:0" for a free port.
func Listen(addr string) (*Server, error) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", addr, err)
	}
	s := &Server{ln: ln, callbacks: make(chan url.Values, 4)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+MetadataPath, s.serveDocument)
	mux.HandleFunc("GET "+CallbackPath, s.serveCallback)
	s.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = s.srv.Serve(ln) }()
	return s, nil
}

// LocalURL is the server's base URL on the loopback interface.
func (s *Server) LocalURL() string {
	return "http://" + s.ln.Addr().String()
}

// Callbacks delivers the query of each request to CallbackPath.
func (s *Server) Callbacks() <-chan url.Values {
	return s.callbacks
}

// SetDocument sets the JSON document served at MetadataPath.
func (s *Server) SetDocument(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.doc = b
	s.mu.Unlock()
	return nil
}

// StartTunnel starts a cloudflared quick tunnel to the server, or returns the
// running tunnel's URL.
func (s *Server) StartTunnel(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tunnel != nil {
		return s.tunnel.URL, nil
	}
	t, err := tunnel.Start(ctx, s.LocalURL())
	if err != nil {
		return "", err
	}
	s.tunnel = t
	return t.URL, nil
}

// WaitReachable polls rawURL until it answers 200, so the authorization
// server can fetch it. It resolves names with public DNS (1.1.1.1), because a
// new tunnel hostname takes a few seconds to appear and a local resolver may
// cache the earlier miss.
func WaitReachable(ctx context.Context, rawURL string) error {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Resolver: &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, "1.1.1.1:53")
		},
	}}
	hc := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{DialContext: dialer.DialContext, ForceAttemptHTTP2: true},
	}
	var lastErr error
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return err
		}
		resp, err := hc.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		lastErr = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%s not reachable: %w", rawURL, lastErr)
		case <-time.After(time.Second):
		}
	}
}

// Close stops the tunnel and the server.
func (s *Server) Close() error {
	s.mu.Lock()
	t := s.tunnel
	s.tunnel = nil
	s.mu.Unlock()
	return errors.Join(t.Close(), s.srv.Close())
}

func (s *Server) serveDocument(w http.ResponseWriter, _ *http.Request) {
	s.mu.Lock()
	doc := s.doc
	s.mu.Unlock()
	if doc == nil {
		http.NotFound(w, nil)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(doc)
}

func (s *Server) serveCallback(w http.ResponseWriter, r *http.Request) {
	select {
	case s.callbacks <- r.URL.Query():
	default: // Nobody is reading; drop repeats such as a reload.
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = fmt.Fprint(w, `<!doctype html><title>Authorization response received</title>
<p style="font-family: system-ui, sans-serif">Authorization response received. Return to the terminal.</p>`)
}
