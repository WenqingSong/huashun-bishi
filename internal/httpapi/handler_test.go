package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"banner-fingerprint/internal/fingerprint"
)

func loadEngine(t *testing.T) *fingerprint.Engine {
	t.Helper()
	rulesPath := filepath.Join("..", "..", "configs", "rules.json")
	engine, err := fingerprint.LoadRules(rulesPath)
	if err != nil {
		t.Fatalf("failed to load rules: %v", err)
	}
	return engine
}

func newTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	handler := NewHandler(loadEngine(t))
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)
	return httptest.NewServer(mux)
}

func TestHealthEndpoint(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/health")
	if err != nil {
		t.Fatalf("health request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var body map[string]interface{}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("health response not valid JSON: %v", err)
	}
	if body["status"] != "ok" {
		t.Errorf("expected status ok, got %v", body["status"])
	}
	if rl, ok := body["rules_loaded"].(float64); !ok || rl <= 0 {
		t.Errorf("expected positive rules_loaded, got %v", body["rules_loaded"])
	}
}

func TestFingerprintNormal(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	input := `[
		{"ip":"10.0.0.1","port":22,"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"},
		{"ip":"10.0.0.2","port":80,"banner":"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
		{"ip":"10.0.0.8","port":9999,"banner":"RANDOM_STUFF"}
	]`

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(input))
	if err != nil {
		t.Fatalf("fingerprint request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200, got %d", resp.StatusCode)
	}

	var results []fingerprint.FingerprintResult
	if err := json.NewDecoder(resp.Body).Decode(&results); err != nil {
		t.Fatalf("fingerprint response not valid JSON: %v", err)
	}

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	if results[0].Protocol != "SSH" || results[0].Product != "OpenSSH" {
		t.Errorf("result 0: expected SSH/OpenSSH, got %s/%s", results[0].Protocol, results[0].Product)
	}
	if results[1].Protocol != "HTTP" || results[1].Product != "nginx" {
		t.Errorf("result 1: expected HTTP/nginx, got %s/%s", results[1].Protocol, results[1].Product)
	}
	if results[2].Protocol != "unknown" {
		t.Errorf("result 2: expected unknown, got %s", results[2].Protocol)
	}
}

func TestFingerprintInvalidJSON(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(`not json`))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for invalid JSON, got %d", resp.StatusCode)
	}
}

func TestFingerprintWrongMethod(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Get(ts.URL + "/fingerprint")
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET on /fingerprint, got %d", resp.StatusCode)
	}
}

func TestFingerprintInvalidPort(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	input := `[{"ip":"1.2.3.4","port":0,"banner":"SSH"}]`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(input))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for port=0, got %d", resp.StatusCode)
	}
}

func TestFingerprintEmptyIP(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	input := `[{"ip":"","port":80,"banner":"HTTP"}]`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(input))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for empty IP, got %d", resp.StatusCode)
	}
}

func TestFingerprintNotArray(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	input := `{"ip":"1.2.3.4","port":80,"banner":"test"}`
	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(input))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusBadRequest {
		t.Errorf("expected 400 for non-array input, got %d", resp.StatusCode)
	}
}

func TestFingerprintEmptyArray(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/fingerprint", "application/json", strings.NewReader(`[]`))
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Errorf("expected 200 for empty array, got %d", resp.StatusCode)
	}

	var results []fingerprint.FingerprintResult
	if err := json.NewDecoder(resp.Body).Decode(&results); err != nil {
		t.Fatalf("response not valid JSON: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestHealthWrongMethod(t *testing.T) {
	ts := newTestServer(t)
	defer ts.Close()

	resp, err := http.Post(ts.URL+"/health", "application/json", nil)
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for POST on /health, got %d", resp.StatusCode)
	}
}
