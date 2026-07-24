package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"

	"banner-fingerprint/internal/fingerprint"
)

func main() {
	filePath := flag.String("file", "testdata/banners.json", "input JSON file path")
	serverURL := flag.String("server", "http://localhost:8080", "server base URL")
	timeoutSec := flag.Int("timeout", 15, "HTTP request timeout in seconds")
	flag.Parse()

	data, err := os.ReadFile(*filePath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot read file %s: %v\n", *filePath, err)
		os.Exit(1)
	}

	var inputs []fingerprint.BannerInput
	if err := json.Unmarshal(data, &inputs); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: invalid JSON in %s: %v\n", *filePath, err)
		os.Exit(1)
	}

	payload, err := json.Marshal(inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot marshal request: %v\n", err)
		os.Exit(1)
	}

	client := &http.Client{Timeout: time.Duration(*timeoutSec) * time.Second}
	resp, err := client.Post(
		*serverURL+"/fingerprint",
		"application/json",
		bytes.NewReader(payload),
	)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: request failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot read response: %v\n", err)
		os.Exit(1)
	}

	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "ERROR: server returned %d: %s\n", resp.StatusCode, string(body))
		os.Exit(1)
	}

	var results []fingerprint.FingerprintResult
	if err := json.Unmarshal(body, &results); err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot parse response: %v\n", err)
		os.Exit(1)
	}

	output, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERROR: cannot format output: %v\n", err)
		os.Exit(1)
	}
	fmt.Println(string(output))
}
