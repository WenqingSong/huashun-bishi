package fingerprint

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func loadTestEngine(t *testing.T) *Engine {
	t.Helper()
	// Find rules.json relative to test file location
	rulesPath := filepath.Join("..", "..", "configs", "rules.json")
	engine, err := LoadRules(rulesPath)
	if err != nil {
		t.Fatalf("failed to load rules: %v", err)
	}
	return engine
}

func TestEngine_LoadRules(t *testing.T) {
	engine := loadTestEngine(t)
	if engine.RulesLoaded() == 0 {
		t.Error("expected rules to be loaded")
	}
	t.Logf("loaded %d rules", engine.RulesLoaded())
}

func TestEngine_OpenSSH(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.1", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"},
	})
	r := results[0]
	if r.Protocol != "SSH" {
		t.Errorf("expected SSH, got %s", r.Protocol)
	}
	if r.Product != "OpenSSH" {
		t.Errorf("expected OpenSSH, got %s", r.Product)
	}
	if r.Version != "8.9p1" {
		t.Errorf("expected version 8.9p1, got %s", r.Version)
	}
	if r.OSHint != "Ubuntu" {
		t.Errorf("expected Ubuntu os_hint, got %s", r.OSHint)
	}
	if r.Confidence != 0.95 {
		t.Errorf("expected confidence 0.95, got %v", r.Confidence)
	}
}

func TestEngine_Nginx(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.2", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html"},
	})
	r := results[0]
	if r.Protocol != "HTTP" {
		t.Errorf("expected HTTP, got %s", r.Protocol)
	}
	if r.Product != "nginx" {
		t.Errorf("expected nginx, got %s", r.Product)
	}
	if r.Version != "1.24.0" {
		t.Errorf("expected version 1.24.0, got %s", r.Version)
	}
}

func TestEngine_Apache(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.3", Port: 8080, Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Debian)\r\nContent-Length: 0"},
	})
	r := results[0]
	if r.Protocol != "HTTP" {
		t.Errorf("expected HTTP, got %s", r.Protocol)
	}
	if r.Product != "Apache" {
		t.Errorf("expected Apache, got %s", r.Product)
	}
	if r.Version != "2.4.57" {
		t.Errorf("expected version 2.4.57, got %s", r.Version)
	}
	if r.OSHint != "Debian" {
		t.Errorf("expected Debian os_hint, got %s", r.OSHint)
	}
}

func TestEngine_Jetty(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.4", Port: 8081, Banner: "HTTP/1.1 404 Not Found\r\nServer: Jetty(9.4.48.v20220622)\r\nConnection: close"},
	})
	r := results[0]
	if r.Protocol != "HTTP" {
		t.Errorf("expected HTTP, got %s", r.Protocol)
	}
	if r.Product != "Jetty" {
		t.Errorf("expected Jetty, got %s", r.Product)
	}
	if r.Version != "9.4.48.v20220622" {
		t.Errorf("expected version 9.4.48.v20220622, got %s", r.Version)
	}
}

func TestEngine_MySQL(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.5", Port: 3306, Banner: "5.7.38-log"},
	})
	r := results[0]
	if r.Protocol != "MySQL" {
		t.Errorf("expected MySQL, got %s", r.Protocol)
	}
	if r.Product != "MySQL" {
		t.Errorf("expected MySQL, got %s", r.Product)
	}
	if r.Version != "5.7.38-log" {
		t.Errorf("expected version 5.7.38-log, got %s", r.Version)
	}
}

func TestEngine_Redis(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.6", Port: 6379, Banner: "-NOAUTH Authentication required."},
	})
	r := results[0]
	if r.Protocol != "Redis" {
		t.Errorf("expected Redis, got %s", r.Protocol)
	}
	if r.Product != "Redis" {
		t.Errorf("expected Redis, got %s", r.Product)
	}
}

func TestEngine_ProFTPD(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.7", Port: 21, Banner: "220 ProFTPD 1.3.5 Server (Debian) [::ffff:10.0.0.7]"},
	})
	r := results[0]
	if r.Protocol != "FTP" {
		t.Errorf("expected FTP, got %s", r.Protocol)
	}
	if r.Product != "ProFTPD" {
		t.Errorf("expected ProFTPD, got %s", r.Product)
	}
	if r.Version != "1.3.5" {
		t.Errorf("expected version 1.3.5, got %s", r.Version)
	}
}

func TestEngine_Unknown(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.0.8", Port: 9999, Banner: "RANDOM_UNKNOWN_SERVICE v42.0-beta"},
	})
	r := results[0]
	if r.Protocol != "unknown" {
		t.Errorf("expected unknown, got %s", r.Protocol)
	}
	if r.Product != "" {
		t.Errorf("expected empty product, got %s", r.Product)
	}
	if r.Version != "" {
		t.Errorf("expected empty version, got %s", r.Version)
	}
	if r.Confidence != 0 {
		t.Errorf("expected confidence 0, got %v", r.Confidence)
	}
}

func TestEngine_EmptyBanner(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "1.2.3.4", Port: 80, Banner: ""},
	})
	r := results[0]
	if r.Protocol != "unknown" {
		t.Errorf("expected unknown for empty banner, got %s", r.Protocol)
	}
	if r.IP != "1.2.3.4" || r.Port != 80 {
		t.Error("expected IP and port preserved")
	}
}

func TestEngine_BatchOrderAndCount(t *testing.T) {
	engine := loadTestEngine(t)
	inputs := []BannerInput{
		{IP: "10.0.0.1", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1"},
		{IP: "10.0.0.2", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
		{IP: "10.0.0.8", Port: 9999, Banner: "UNKNOWN"},
	}
	results := engine.Identify(inputs)
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}
	if results[0].IP != "10.0.0.1" {
		t.Errorf("result 0 IP mismatch: %s", results[0].IP)
	}
	if results[1].IP != "10.0.0.2" {
		t.Errorf("result 1 IP mismatch: %s", results[1].IP)
	}
	if results[2].IP != "10.0.0.8" {
		t.Errorf("result 2 IP mismatch: %s", results[2].IP)
	}
	if results[0].Protocol == "unknown" {
		t.Error("result 0 should be identified")
	}
	if results[2].Protocol != "unknown" {
		t.Error("result 2 should be unknown")
	}
}

func TestEngine_vsFTPd(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.1.1", Port: 21, Banner: "220 (vsFTPd 3.0.3)"},
	})
	r := results[0]
	if r.Protocol != "FTP" {
		t.Errorf("expected FTP, got %s", r.Protocol)
	}
	if r.Product != "vsFTPd" {
		t.Errorf("expected vsFTPd, got %s", r.Product)
	}
	if r.Version != "3.0.3" {
		t.Errorf("expected version 3.0.3, got %s", r.Version)
	}
}

func TestEngine_HTTPGeneric(t *testing.T) {
	engine := loadTestEngine(t)
	results := engine.Identify([]BannerInput{
		{IP: "10.0.2.1", Port: 8080, Banner: "HTTP/1.1 200 OK\r\nServer: SomeCustomServer/1.0\r\nConnection: close"},
	})
	r := results[0]
	if r.Protocol != "HTTP" {
		t.Errorf("expected HTTP (generic), got %s", r.Protocol)
	}
}

func TestEngine_RulesFile(t *testing.T) {
	// Verify testdata/banners.json can be loaded and all items can be processed
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "banners.json"))
	if err != nil {
		t.Fatalf("cannot read testdata: %v", err)
	}
	var inputs []BannerInput
	if err := json.Unmarshal(data, &inputs); err != nil {
		t.Fatalf("cannot parse testdata: %v", err)
	}
	engine := loadTestEngine(t)
	results := engine.Identify(inputs)
	if len(results) != 8 {
		t.Errorf("expected 8 results, got %d", len(results))
	}
	// Check specific products are present
	products := make(map[string]bool)
	for _, r := range results {
		products[r.Product] = true
	}
	for _, want := range []string{"OpenSSH", "nginx", "Apache", "Jetty", "MySQL", "Redis", "ProFTPD"} {
		if !products[want] {
			t.Errorf("expected product %q in results", want)
		}
	}
}
