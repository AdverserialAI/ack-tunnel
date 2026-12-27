package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/AdverserialAI/ack-tunnel/internal/agents"
	"github.com/AdverserialAI/ack-tunnel/internal/attest"
	"github.com/AdverserialAI/ack-tunnel/internal/catalog"
	"github.com/AdverserialAI/ack-tunnel/internal/proxy"
	"github.com/AdverserialAI/ack-tunnel/internal/uiapi"
	"github.com/AdverserialAI/ack-tunnel/internal/usage"
	"github.com/AdverserialAI/ack-tunnel/internal/vault"
)

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "verify":
			runVerify()
			return
		case "agents":
			runAgentsCLI(os.Args[2:])
			return
		case "key":
			runKeyCLI(os.Args[2:])
			return
		case "serve":
			runDaemon(false, os.Args[2:])
			return
		case "version", "--version", "-v":
			fmt.Printf("ACK Tunnel %s by Adverserial AI (%s/%s)\n", uiapi.Version, runtime.GOOS, runtime.GOARCH)
			return
		case "help", "--help", "-h":
			printUsage()
			return
		}
	}
	runDaemon(true, os.Args[1:])
}

func printUsage() {
	fmt.Printf(`ACK Tunnel %s — by Adverserial AI

Usage:
  ack-tunnel                     Start verified local tunnel and open the ACK Tunnel UI
  ack-tunnel serve [--no-ui]     Run headless local proxy daemon (127.0.0.1:8787)
  ack-tunnel verify              Run all 6 Intel TDX, NVIDIA CC & Rekor attestation checks
  ack-tunnel key verify <key>    Verify an Adverserial AI API key against billing.adverserial.ai
  ack-tunnel key set <key>       Verify and encrypt-save your Adverserial AI API key
  ack-tunnel agents list         Detect installed coding harnesses (macOS, Windows, Linux)
  ack-tunnel agents connect <id> [model]   Configure a harness with CyberGLM, CyberKimi & CyberSeek
  ack-tunnel agents disconnect <id>        Reversibly restore a harness to its prior config

Models (Text-Only Confidential TEE):
  adverserial/cyberglm   CyberGLM   $2.10/1M in · $6.60/1M out · $0.39/1M cache  (Default)
  adverserial/cyberkimi  CyberKimi  $3.00/1M in · $15.00/1M out · $0.30/1M cache (Frontier)
  adverserial/cyberseek  CyberSeek  $0.45/1M in · $1.80/1M out · $0.015/1M cache (Low-cost)
`, uiapi.Version)
}

func runDaemon(openUI bool, args []string) {
	fs := flag.NewFlagSet("ack-tunnel", flag.ExitOnError)
	noOpen := fs.Bool("no-open", false, "Do not open browser automatically")
	noUI := fs.Bool("no-ui", false, "Disable local web UI control plane")
	port := fs.Int("port", 0, "Override proxy listen port (default 8787)")
	uiPort := fs.Int("ui-port", 0, "Override UI listen port (default 8788)")
	_ = fs.Parse(args)

	store, err := vault.Open("")
	must(err)
	cfg, err := store.Load()
	must(err)
	if *port > 0 {
		cfg.ListenPort = *port
		_ = store.Save(cfg)
	}
	if *uiPort > 0 {
		cfg.UIPort = *uiPort
		_ = store.Save(cfg)
	}

	ledger, err := usage.Open(store.Dir)
	must(err)
	mgr, err := agents.NewManager(store.Dir)
	must(err)
	prx := proxy.New(store, ledger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	fmt.Printf("ACK Tunnel %s (by Adverserial AI)\n", uiapi.Version)
	fmt.Printf("Verifying hardware attestation at %s...\n", cfg.APIBaseURL)
	if err := prx.Start(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "Warning: tunnel could not auto-start (%v). Open the UI to inspect checks.\n", err)
	} else {
		_, origin, proof, _ := prx.Snapshot()
		fmt.Printf("  [VERIFIED] Proxy listening on %s/v1\n", origin)
		if proof != nil {
			fmt.Printf("  [ATTESTED] %s · TLS SPKI %s · %d/6 checks passed\n", proof.ProxyVersion, proof.TLSSPKISHA256[:24]+"…", len(proof.Checks))
		}
	}

	if !*noUI {
		uiHandler := uiapi.New(store, prx, mgr, ledger)
		uiAddr := fmt.Sprintf("127.0.0.1:%d", cfg.UIPort)
		ln, lerr := net.Listen("tcp", uiAddr)
		if lerr != nil {
			ln, lerr = net.Listen("tcp", "127.0.0.1:0")
			must(lerr)
		}
		uiURL := "http://" + ln.Addr().String()
		uiSrv := &http.Server{Handler: uiHandler, ReadHeaderTimeout: 15 * time.Second}
		go func() { _ = uiSrv.Serve(ln) }()
		fmt.Printf("  [UI READY] %s\n", uiURL)
		if openUI && !*noOpen {
			openBrowser(uiURL)
		}
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = uiSrv.Shutdown(shCtx)
		_ = prx.Stop(shCtx)
		return
	}

	<-ctx.Done()
	shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = prx.Stop(shCtx)
}

func runVerify() {
	store, err := vault.Open("")
	must(err)
	cfg, err := store.Load()
	must(err)
	proof, err := attest.Verify(context.Background(), cfg.APIBaseURL, cfg.PolicyURL, cfg.WatchdogURL)
	if proof != nil {
		for _, c := range proof.Checks {
			mark := "FAIL"
			if c.Status == "pass" {
				mark = "PASS"
			}
			fmt.Printf("  [%s] %-24s %s\n", mark, c.Title, c.Detail)
		}
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "\nATTESTATION FAILED: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("\nACK TUNNEL ATTESTATION: VERIFIED (%s)\n", proof.Endpoint)
}

func runKeyCLI(args []string) {
	if len(args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: ack-tunnel key <verify|set> <api-key>")
		os.Exit(2)
	}
	store, err := vault.Open("")
	must(err)
	cfg, err := store.Load()
	must(err)
	res := vault.ValidateAPIKey(context.Background(), cfg.BillingURL, args[1], "")
	if !res.Valid {
		fmt.Fprintf(os.Stderr, "Key check failed: %s\n", res.Message)
		os.Exit(1)
	}
	if args[0] == "set" {
		_, err := store.SaveAPIKey(args[1], res.VerifiedAt)
		must(err)
		fmt.Printf("Verified and saved Adverserial AI API key (%s) to %s\n", res.KeyMask, store.Dir)
		return
	}
	fmt.Printf("Valid Adverserial AI API key (%s): %s\n", res.KeyMask, res.Message)
}

func runAgentsCLI(args []string) {
	store, err := vault.Open("")
	must(err)
	cfg, err := store.Load()
	must(err)
	mgr, err := agents.NewManager(store.Dir)
	must(err)

	if len(args) == 0 || args[0] == "list" {
		for _, a := range mgr.List() {
			inst := "not installed"
			if a.Installed {
				inst = "installed"
			}
			conn := "disconnected"
			if a.Connected {
				conn = "connected (" + a.DefaultModel + ")"
			}
			fmt.Printf("  %-18s %-14s %-34s %s\n", a.ID, inst, conn, a.ConfigPath)
		}
		return
	}
	if args[0] == "connect" && len(args) >= 2 {
		model := cfg.DefaultModel
		if len(args) >= 3 {
			model = args[2]
		}
		origin := fmt.Sprintf("http://%s:%d", cfg.ListenHost, cfg.ListenPort)
		st, err := mgr.Connect(args[1], origin, cfg.LocalToken, model, catalog.CanonicalModels())
		must(err)
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return
	}
	if args[0] == "disconnect" && len(args) >= 2 {
		st, err := mgr.Disconnect(args[1])
		must(err)
		fmt.Printf("Disconnected %s and restored prior configuration at %s\n", st.Name, st.ConfigPath)
		return
	}
	fmt.Fprintln(os.Stderr, "usage: ack-tunnel agents <list|connect <id> [model]|disconnect <id>>")
	os.Exit(2)
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	_ = cmd.Start()
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "ack-tunnel: %s\n", strings.TrimSpace(err.Error()))
		os.Exit(1)
	}
}
