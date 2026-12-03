// Package api exposes the Serinus log write and read endpoints.
package api

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mig5/serinus/core/internal/bundle"
	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/logstore"
	"github.com/mig5/serinus/core/internal/pow"
)

type Server struct {
	Log       logstore.Log
	Tiles     logstore.TileReader
	LogPub    hybrid.Public
	BundleDir string
	Hosted    bool
	PowBits   int
	mu        sync.Mutex
	lastSeen  map[string]time.Time
	trusted   []*net.IPNet
}

func (s *Server) SetTrustedProxies(cidrs []string) error {
	s.trusted = nil
	for _, c := range cidrs {
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return fmt.Errorf("trusted proxy %q: %w", c, err)
		}
		s.trusted = append(s.trusted, n)
	}
	return nil
}

func (s *Server) clientHost(r *http.Request) string {
	host := remoteHost(r.RemoteAddr)
	if len(s.trusted) == 0 {
		return host
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return host
	}
	trusted := false
	for _, n := range s.trusted {
		if n.Contains(ip) {
			trusted = true
			break
		}
	}
	if !trusted {
		return host
	}
	if xr := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(xr) != nil {
		return xr
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		for i := len(parts) - 1; i >= 0; i-- {
			if candidate := net.ParseIP(strings.TrimSpace(parts[i])); candidate != nil {
				return candidate.String()
			}
		}
	}
	return host
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /v1/config", s.config)
	mux.HandleFunc("POST /v1/statements", s.submit)
	mux.HandleFunc("GET /v1/statements/{hash}", s.getStatement)
	mux.HandleFunc("GET /v1/log/checkpoint", s.getCheckpoint)
	mux.HandleFunc("GET /v1/log/note", s.getNote)
	mux.HandleFunc("GET /v1/log/tile/", s.getTile)
	mux.HandleFunc("GET /v1/log/proof/{hash}", s.getProof)
	mux.HandleFunc("GET /v1/log/entries", s.getEntries)
	return mux
}

func (s *Server) config(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"schema": "serinus/log-config/1", "hosted": s.Hosted,
		"pow_bits": s.PowBits, "log_public": s.LogPub,
	})
}

func (s *Server) submit(w http.ResponseWriter, r *http.Request) {
	if !s.allowed("ip:" + s.clientHost(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	b, err := bundle.Decode(body)
	if err != nil {
		http.Error(w, "invalid bundle: "+err.Error(), http.StatusBadRequest)
		return
	}
	if err := b.VerifyEpoch(); err != nil {
		http.Error(w, "verification failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	sth, err := b.Statement.Hash()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if s.Hosted {
		if b.Pow == nil {
			http.Error(w, "proof of work is required", http.StatusBadRequest)
			return
		}
		if err := pow.Verify(sth, *b.Pow); err != nil {
			http.Error(w, "proof of work: "+err.Error(), http.StatusBadRequest)
			return
		}
		if s.PowBits > 0 && b.Pow.Bits < s.PowBits {
			http.Error(w, "proof of work difficulty too low", http.StatusBadRequest)
			return
		}
	}
	bh, err := b.Hash()
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	receipt, err := s.Log.Append(sth, bh)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	b.Receipt = &receipt
	b.Log = &s.LogPub
	raw, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if err := os.MkdirAll(s.BundleDir, 0o755); err != nil {
		http.Error(w, "bundle store unavailable", http.StatusInternalServerError)
		return
	}
	if err := os.WriteFile(filepath.Join(s.BundleDir, hexOf(sth)+".json"), raw, 0o644); err != nil {
		http.Error(w, "bundle store unavailable", http.StatusInternalServerError)
		return
	}
	slog.Info("statement logged", "org", b.Statement.Org.ID, "sequence", b.Statement.Sequence, "index", receipt.Index)
	writeJSON(w, http.StatusCreated, b)
}

func remoteHost(addr string) string {
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[:i]
	}
	return addr
}

func (s *Server) allowed(key string) bool {
	return s.allowedMode(key, s.Hosted)
}

func (s *Server) allowedRead(key string) bool {
	return s.allowedMode(key, true)
}

func (s *Server) allowedMode(key string, enabled bool) bool {
	if !enabled {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastSeen == nil {
		s.lastSeen = map[string]time.Time{}
	}
	now := time.Now()
	if len(s.lastSeen) > 100000 {
		cutoff := now.Add(-10 * time.Minute)
		for k, t := range s.lastSeen {
			if t.Before(cutoff) {
				delete(s.lastSeen, k)
			}
		}
		if len(s.lastSeen) > 100000 {
			s.lastSeen = map[string]time.Time{}
		}
	}
	if t, ok := s.lastSeen[key]; ok && now.Sub(t) < 2*time.Second {
		return false
	}
	s.lastSeen[key] = now
	return true
}

func (s *Server) getStatement(w http.ResponseWriter, r *http.Request) {
	h, ok := parseHashPath(r.PathValue("hash"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.BundleDir, hexOf(h)+".json"))
	if err != nil {
		if os.IsNotExist(err) {
			http.NotFound(w, r)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

func (s *Server) getCheckpoint(w http.ResponseWriter, r *http.Request) {
	if !s.allowedRead("read:" + s.clientHost(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	cp, err := s.Log.Checkpoint()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, cp)
}

func (s *Server) getNote(w http.ResponseWriter, r *http.Request) {
	if s.Tiles == nil {
		http.NotFound(w, r)
		return
	}
	note, err := s.Tiles.ReadCheckpoint(r.Context())
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write(note)
}

func (s *Server) getTile(w http.ResponseWriter, r *http.Request) {
	if s.Tiles == nil {
		http.NotFound(w, r)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/v1/log/tile/")
	var data []byte
	var err error
	if strings.HasPrefix(rest, "entries/") {
		idx, p, ok := parseTileCoord(strings.TrimPrefix(rest, "entries/"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		data, err = s.Tiles.ReadEntryBundle(r.Context(), idx, p)
	} else {
		parts := strings.SplitN(rest, "/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		level, lerr := strconv.ParseUint(parts[0], 10, 64)
		idx, p, ok := parseTileCoord(parts[1])
		if lerr != nil || !ok {
			http.NotFound(w, r)
			return
		}
		data, err = s.Tiles.ReadTile(r.Context(), level, idx, p)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(data)
}

func parseTileCoord(s string) (uint64, uint8, bool) {
	p := uint8(0)
	if i := strings.Index(s, ".p/"); i >= 0 {
		v, err := strconv.ParseUint(s[i+3:], 10, 8)
		if err != nil {
			return 0, 0, false
		}
		p = uint8(v)
		s = s[:i]
	}
	idx, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, 0, false
	}
	return idx, p, true
}

func (s *Server) getProof(w http.ResponseWriter, r *http.Request) {
	h := r.PathValue("hash")
	if _, ok := s.Log.Get(h); !ok {
		http.NotFound(w, r)
		return
	}
	raw, err := os.ReadFile(filepath.Join(s.BundleDir, hexOf(h)+".json"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var b bundle.Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if b.Receipt == nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, b.Receipt)
}

func (s *Server) getEntries(w http.ResponseWriter, r *http.Request) {
	if !s.allowedRead("read:" + s.clientHost(r)) {
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
	limit := 1000
	if v, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && v > 0 && v <= 1000 {
		limit = v
	}
	entries := s.Log.Entries()
	out := make([]logstore.Entry, 0)
	for _, e := range entries {
		if e.Index >= since {
			out = append(out, e)
			if len(out) >= limit {
				break
			}
		}
	}
	next := uint64(0)
	if len(out) > 0 && out[len(out)-1].Index+1 < uint64(len(entries)) {
		next = out[len(out)-1].Index + 1
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": out, "size": len(entries), "next": next})
}

func hexOf(h string) string { return strings.TrimPrefix(h, "sha256:") }

func parseHashPath(value string) (string, bool) {
	h := strings.TrimPrefix(value, "sha256:")
	if len(h) != 64 {
		return "", false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return "sha256:" + h, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

var _ = fmt.Sprintf
