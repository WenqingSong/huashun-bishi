package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"banner-fingerprint/internal/fingerprint"
	"banner-fingerprint/internal/httpapi"
)

func main() {
	// Healthcheck mode: check a URL and exit
	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "usage: server -healthcheck <url>")
			os.Exit(1)
		}
		doHealthcheck(os.Args[2])
		return
	}

	listenAddr := os.Getenv("LISTEN_ADDR")
	if listenAddr == "" {
		listenAddr = ":8080"
	}
	rulesPath := os.Getenv("RULES_PATH")
	if rulesPath == "" {
		rulesPath = "configs/rules.json"
	}

	engine, err := fingerprint.LoadRules(rulesPath)
	if err != nil {
		log.Fatalf("ERROR: failed to load rules from %s: %v", rulesPath, err)
	}
	log.Printf("loaded %d rules from %s", engine.RulesLoaded(), rulesPath)

	handler := httpapi.NewHandler(engine)
	mux := http.NewServeMux()
	handler.RegisterRoutes(mux)

	srv := &http.Server{
		Addr:         listenAddr,
		Handler:      mux,
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	// Graceful shutdown
	idleConnsClosed := make(chan struct{})
	go func() {
		sigCh := make(chan os.Signal, 1)
		signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
		<-sigCh
		log.Println("shutting down gracefully...")
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			log.Printf("shutdown error: %v", err)
		}
		close(idleConnsClosed)
	}()

	log.Printf("listening on %s", listenAddr)
	if err := srv.ListenAndServe(); err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
	<-idleConnsClosed
	log.Println("server stopped")
}

func doHealthcheck(url string) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		fmt.Fprintf(os.Stderr, "healthcheck failed: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(os.Stderr, "healthcheck returned status %d\n", resp.StatusCode)
		os.Exit(1)
	}
	fmt.Println("healthcheck: OK")
	os.Exit(0)
}
