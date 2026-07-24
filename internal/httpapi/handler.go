package httpapi

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"banner-fingerprint/internal/fingerprint"
)

const maxBodySize = 2 << 20 // 2 MiB

// Handler holds the dependencies for HTTP endpoints.
type Handler struct {
	Engine *fingerprint.Engine
}

// NewHandler creates a Handler with the given engine.
func NewHandler(engine *fingerprint.Engine) *Handler {
	return &Handler{Engine: engine}
}

// RegisterRoutes sets up the HTTP routes on the default mux for simplicity
// (avoids third-party routers by using the standard library).
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/fingerprint", h.handleFingerprint)
	mux.HandleFunc("/health", h.handleHealth)
}

func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"status":       "ok",
		"rules_loaded": h.Engine.RulesLoaded(),
	})
}

func (h *Handler) handleFingerprint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, `{"error":"method not allowed"}`, http.StatusMethodNotAllowed)
		return
	}

	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		// Be lenient: also accept missing content-type for convenience
	}

	// Limit request body size
	r.Body = http.MaxBytesReader(w, r.Body, maxBodySize)

	body, err := io.ReadAll(r.Body)
	if err != nil {
		http.Error(w, `{"error":"request body too large"}`, http.StatusRequestEntityTooLarge)
		return
	}

	var inputs []fingerprint.BannerInput
	if err := json.Unmarshal(body, &inputs); err != nil {
		http.Error(w, fmt.Sprintf(`{"error":"invalid JSON: %s"}`, err.Error()), http.StatusBadRequest)
		return
	}

	if inputs == nil {
		// JSON "null" or missing array
		http.Error(w, `{"error":"request body must be a JSON array"}`, http.StatusBadRequest)
		return
	}

	// Validate each input
	for i, in := range inputs {
		if in.IP == "" {
			http.Error(w, fmt.Sprintf(`{"error":"item %d: ip is required"}`, i), http.StatusBadRequest)
			return
		}
		if in.Port < 1 || in.Port > 65535 {
			http.Error(w, fmt.Sprintf(`{"error":"item %d: port %d out of range [1,65535]"}`, i, in.Port), http.StatusBadRequest)
			return
		}
	}

	results := h.Engine.Identify(inputs)
	writeJSON(w, http.StatusOK, results)
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}
