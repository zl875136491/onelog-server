package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"
)

const maxBatch = 4 << 20

var identifier = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$`)
var eventID = regexp.MustCompile(`^[a-f0-9]{64}$`)

type scope struct {
	AppID         string   `json:"app_id"`
	Env           string   `json:"env"`
	RequestSource string   `json:"request_source,omitempty"`
	AuditSource   string   `json:"audit_source,omitempty"`
	HTTPRoutes    []string `json:"http_routes,omitempty"`
}

type machine struct {
	Fingerprint string  `json:"certificate_sha256"`
	Scopes      []scope `json:"scopes"`
}

type registration struct {
	AppID string `json:"app_id"`
	Env   string `json:"env"`
	Kind  string `json:"kind"`
}

type event struct {
	SchemaVersion    int      `json:"schema_version"`
	AppID            string   `json:"app_id"`
	Env              string   `json:"env"`
	AgentID          string   `json:"agent_id"`
	SourceID         string   `json:"source_id"`
	EventID          string   `json:"event_id"`
	EventTime        string   `json:"event_time"`
	CollectedAt      string   `json:"collected_at"`
	Stream           string   `json:"stream"`
	LogType          string   `json:"log_type"`
	Level            string   `json:"level"`
	Message          string   `json:"message"`
	RequestCompleted bool     `json:"request_completed"`
	Status           int      `json:"status,omitempty"`
	LatencyMS        float64  `json:"latency_ms,omitempty"`
	Route            string   `json:"route,omitempty"`
	TraceID          string   `json:"trace_id,omitempty"`
	AuditAction      string   `json:"audit_action,omitempty"`
	HTTPRoutes       []string `json:"onelog_http_routes,omitempty"`
}

func (m machine) grant(reg registration) (scope, bool) {
	for _, grant := range m.Scopes {
		if grant.AppID == reg.AppID && grant.Env == reg.Env {
			return grant, true
		}
	}
	return scope{}, false
}

type gateway struct {
	registry string
	upstream string
	token    string
	client   *http.Client
	active   chan struct{}
}

func readRecord[T any](path string) (T, error) {
	var value T
	data, err := os.ReadFile(path)
	if err == nil {
		err = json.Unmarshal(data, &value)
	}
	return value, err
}

func (g *gateway) authorized(r *http.Request) (string, machine, bool) {
	certificate := r.TLS.PeerCertificates[0]
	id, ok := strings.CutPrefix(certificate.Subject.CommonName, "onelog-")
	if !ok || !identifier.MatchString(id) {
		return "", machine{}, false
	}
	policy, err := readRecord[machine](filepath.Join(g.registry, "machines", id+".json"))
	sum := sha256.Sum256(certificate.Raw)
	return id, policy, err == nil && policy.Fingerprint == hex.EncodeToString(sum[:])
}

func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case g.active <- struct{}{}:
		defer func() { <-g.active }()
	default:
		http.Error(w, "Beacon is busy", http.StatusServiceUnavailable)
		return
	}
	id, policy, allowed := g.authorized(r)
	if !allowed {
		http.Error(w, "machine certificate is not registered", http.StatusForbidden)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/health":
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPut && strings.HasPrefix(r.URL.Path, "/v1/sources/"):
		g.register(w, r, id, policy)
	case r.Method == http.MethodPost && r.URL.Path == "/v1/ingest":
		g.ingest(w, r, id, policy)
	default:
		http.NotFound(w, r)
	}
}

func (g *gateway) register(w http.ResponseWriter, r *http.Request, id string, policy machine) {
	source := strings.TrimPrefix(r.URL.Path, "/v1/sources/")
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
	var reg registration
	if err != nil || !identifier.MatchString(source) || json.Unmarshal(body, &reg) != nil {
		http.Error(w, "invalid source registration", http.StatusBadRequest)
		return
	}
	switch reg.Kind {
	case "docker", "file", "nginx_access", "nginx_error", "journald", "kernel":
	default:
		http.Error(w, "unsupported source kind", http.StatusBadRequest)
		return
	}
	if _, ok := policy.grant(reg); !ok {
		http.Error(w, "app and environment are outside the machine's grant", http.StatusForbidden)
		return
	}
	path := filepath.Join(g.registry, "sources", id, source+".json")
	if err := createRegistration(path, reg); err != nil {
		if errors.Is(err, os.ErrExist) {
			existing, readErr := readRecord[registration](path)
			if readErr == nil && existing == reg {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			http.Error(w, "source ID already has a different registration", http.StatusConflict)
			return
		}
		log.Printf("persist source registration: %v", err)
		http.Error(w, "source registry is unavailable", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func createRegistration(path string, reg registration) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".registration-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(reg)
	if err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(file.Name(), path)
}

func (g *gateway) ingest(w http.ResponseWriter, r *http.Request, id string, policy machine) {
	var reader io.Reader = http.MaxBytesReader(w, r.Body, maxBatch)
	switch r.Header.Get("Content-Encoding") {
	case "", "identity":
	case "gzip":
		decompressor, err := gzip.NewReader(reader)
		if err != nil {
			http.Error(w, "invalid gzip", http.StatusBadRequest)
			return
		}
		defer decompressor.Close()
		reader = decompressor
	default:
		http.Error(w, "unsupported compression", http.StatusUnsupportedMediaType)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(reader, maxBatch+1))
	if err != nil || len(raw) > maxBatch {
		http.Error(w, "invalid or oversized batch", http.StatusRequestEntityTooLarge)
		return
	}
	normalized, status := g.authorizeBatch(raw, id, policy)
	if status != http.StatusOK {
		http.Error(w, "batch contains invalid or unauthorized events", status)
		return
	}
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, g.upstream, normalized)
	if err == nil {
		req.Header.Set("Content-Type", "application/stream+json")
		req.SetBasicAuth("onelog-ingress", g.token)
		response, sendErr := g.client.Do(req)
		if sendErr == nil {
			io.Copy(io.Discard, io.LimitReader(response.Body, 4096))
			response.Body.Close()
			if response.StatusCode >= 200 && response.StatusCode < 300 {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
	}
	http.Error(w, "regional pipeline has not acknowledged the batch", http.StatusServiceUnavailable)
}

func (g *gateway) authorizeBatch(raw []byte, id string, policy machine) (*bytes.Buffer, int) {
	out := new(bytes.Buffer)
	encoder := json.NewEncoder(out)
	lines := bufio.NewScanner(bytes.NewReader(raw))
	lines.Buffer(make([]byte, 64<<10), maxBatch)
	registrations := make(map[string]registration)
	for lines.Scan() {
		var entry event
		if err := json.Unmarshal(lines.Bytes(), &entry); err != nil || entry.SchemaVersion != 1 ||
			!identifier.MatchString(entry.SourceID) || !eventID.MatchString(entry.EventID) {
			return nil, http.StatusBadRequest
		}
		if _, err := time.Parse(time.RFC3339Nano, entry.EventTime); err != nil {
			return nil, http.StatusBadRequest
		}
		reg, found := registrations[entry.SourceID]
		if !found {
			var err error
			reg, err = readRecord[registration](filepath.Join(g.registry, "sources", id, entry.SourceID+".json"))
			if err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return nil, http.StatusForbidden
				}
				return nil, http.StatusServiceUnavailable
			}
			registrations[entry.SourceID] = reg
		}
		grant, allowed := policy.grant(reg)
		if !allowed || entry.AppID != reg.AppID || entry.Env != reg.Env || entry.AgentID != id {
			return nil, http.StatusForbidden
		}
		entry.RequestCompleted = entry.RequestCompleted && grant.RequestSource == entry.SourceID
		entry.HTTPRoutes = grant.HTTPRoutes
		if grant.AuditSource != entry.SourceID {
			entry.AuditAction = ""
		}
		if err := encoder.Encode(entry); err != nil {
			return nil, http.StatusBadRequest
		}
	}
	if lines.Err() != nil || out.Len() == 0 {
		return nil, http.StatusBadRequest
	}
	return out, http.StatusOK
}

func main() {
	addr := flag.String("listen", ":7443", "HTTPS listen address")
	cert := flag.String("cert", "/tls/beacon.crt", "Beacon server certificate")
	key := flag.String("key", "/tls/beacon.key", "Beacon private key")
	ca := flag.String("ca", "/tls/ca.crt", "trusted CA for machine certificates")
	registry := flag.String("registry", "/registry", "persistent registry root")
	upstream := flag.String("upstream", "http://vector:6010/ingest", "private Vector HTTP source")
	flag.Parse()
	token := os.Getenv("ONELOG_INTERNAL_TOKEN")
	if len(token) < 32 {
		log.Fatal("ONELOG_INTERNAL_TOKEN must be set")
	}
	pem, err := os.ReadFile(*ca)
	if err != nil {
		log.Fatal(err)
	}
	clients := x509.NewCertPool()
	if !clients.AppendCertsFromPEM(pem) {
		log.Fatal("no trusted machine CA in certificate file")
	}
	server := &http.Server{
		Addr:      *addr,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: clients},
		Handler: &gateway{registry: *registry, upstream: *upstream, token: token,
			client: &http.Client{Timeout: 20 * time.Second}, active: make(chan struct{}, 32)},
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 40 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10,
	}
	done := make(chan error, 1)
	go func() { done <- server.ListenAndServeTLS(*cert, *key) }()
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-done:
		log.Fatal(err)
	case <-signals:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			log.Print(fmt.Errorf("HTTPS shutdown: %w", err))
		}
	}
}
