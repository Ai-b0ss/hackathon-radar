// Command radar-fetcher is the concurrent Go HTTP/2 + parser worker for Hackathon Radar v2.
// It reads a BatchRequest JSON from stdin (or --input) and writes a FetchReport JSON to stdout (or --output).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/fetch"
	"github.com/ai-b0ss/hackathon-radar/fetcher/internal/schema"
)

func main() {
	var (
		inputPath      = flag.String("input", "", "Input BatchRequest JSON file (default: stdin)")
		outputPath     = flag.String("output", "", "Output FetchReport JSON file (default: stdout)")
		workersFlag    = flag.Int("workers", 0, "Override concurrent workers")
		timeoutMSFlag  = flag.Int("timeout-ms", 0, "Override default request timeout in ms")
		retriesFlag    = flag.Int("retries", 1, "Retry attempts for retryable errors")
		profileFlag    = flag.String("profile", "", "Header profile override: browser | bot")
		allowTunFakeIP = flag.Bool("allow-tun-fakeip", false, "Allow 198.18.0.0/15 TUN Fake-IP (local/RU workstation only)")
		allowLocalTest = flag.Bool("allow-local-test", false, "Allow loopback addresses for offline local integration tests only")
	)
	flag.Parse()

	var raw []byte
	var err error
	if *inputPath != "" {
		raw, err = os.ReadFile(*inputPath)
	} else {
		raw, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "radar-fetcher: read input: %v\n", err)
		os.Exit(2)
	}

	var req schema.BatchRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintf(os.Stderr, "radar-fetcher: decode BatchRequest JSON: %v\n", err)
		os.Exit(2)
	}

	workers := req.Workers
	if *workersFlag > 0 {
		workers = *workersFlag
	}
	if workers <= 0 {
		workers = 24
	}

	timeoutMS := req.DefaultTimeoutMS
	if *timeoutMSFlag > 0 {
		timeoutMS = *timeoutMSFlag
	}
	if timeoutMS <= 0 {
		timeoutMS = 10000
	}

	profile := req.Profile
	if *profileFlag != "" {
		profile = *profileFlag
	}
	if profile == "" {
		profile = "browser"
	}

	tunAllowed := req.AllowTunFakeIP || *allowTunFakeIP || os.Getenv("RADAR_ALLOW_TUN_FAKEIP") == "1"

	f, err := fetch.New(fetch.Options{
		DefaultPerHost:    2,
		DefaultRPS:        3.0,
		DefaultTimeout:    time.Duration(timeoutMS) * time.Millisecond,
		Retries:           *retriesFlag,
		MaxBytes:          req.MaxBytes,
		Profile:           profile,
		HostPolicies:      req.HostPolicies,
		AllowLocalForTest: *allowLocalTest,
		AllowTunFakeIP:    tunAllowed,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "radar-fetcher: init fetcher: %v\n", err)
		os.Exit(1)
	}
	defer f.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()

	report := f.RunBatch(ctx, req.Jobs, workers)

	encoded, err := json.Marshal(report)
	if err != nil {
		fmt.Fprintf(os.Stderr, "radar-fetcher: encode report: %v\n", err)
		os.Exit(1)
	}

	if *outputPath != "" {
		if err := os.WriteFile(*outputPath, append(encoded, '\n'), 0644); err != nil {
			fmt.Fprintf(os.Stderr, "radar-fetcher: write output: %v\n", err)
			os.Exit(1)
		}
		return
	}
	_, _ = os.Stdout.Write(append(encoded, '\n'))
}
