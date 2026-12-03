package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"hydramux/internal/domain"
	"hydramux/internal/mux"
)

func main() {
	socksAddr := flag.String("socks", "127.0.0.1:10800", "SOCKS5 listen address")
	httpAddr := flag.String("http", "127.0.0.1:10801", "HTTP proxy listen address")
	nicSpec := flag.String("nics", "", "Comma-separated ifIndex:weight list (e.g. 12:2,15:1); empty = auto-discover all IPv4 NICs")
	benchURL := flag.String("bench", "", "Optional target HTTP URL for concurrent multi-NIC throughput verification")
	benchConns := flag.Int("c", 8, "Concurrent workers for -bench")
	benchReqs := flag.Int("n", 32, "Total requests for -bench")
	flag.Parse()

	nics, err := discoverIPv4NICs(*nicSpec)
	if err != nil {
		fmt.Fprintf(os.Stderr, "discover NICs failed: %v\n", err)
		os.Exit(1)
	}
	if len(nics) == 0 {
		fmt.Fprintln(os.Stderr, "no eligible IPv4 network interfaces found")
		os.Exit(1)
	}

	eng := mux.NewEngine(domain.MuxConfig{
		SOCKS5Addr: *socksAddr,
		HTTPAddr:   *httpAddr,
	}, nil)

	fmt.Println("=== HydraMux Phase 1 Pool ===")
	for _, n := range nics {
		eng.Pool.Upsert(n)
		fmt.Printf("  [ifIndex=%-3d] %-24s IP=%-15s MAC=%-17s Weight=%d\n",
			n.IfIndex, n.Alias, n.IPv4.String(), n.MAC, n.Weight)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		if err := eng.Run(ctx); err != nil {
			fmt.Fprintf(os.Stderr, "engine exited with error: %v\n", err)
		}
	}()

	fmt.Printf("Listening: SOCKS5=%s  HTTP=%s\n", *socksAddr, *httpAddr)

	if *benchURL != "" {
		time.Sleep(250 * time.Millisecond)
		runBenchmark(*httpAddr, *benchURL, *benchConns, *benchReqs, eng)
		stop()
		return
	}

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Println("Shutting down HydraMux...")
			return
		case <-ticker.C:
			printStats(eng)
		}
	}
}

func discoverIPv4NICs(spec string) ([]domain.NICInfo, error) {
	weights := map[uint32]int{}
	filter := false
	if strings.TrimSpace(spec) != "" {
		filter = true
		for _, part := range strings.Split(spec, ",") {
			kv := strings.Split(strings.TrimSpace(part), ":")
			idx64, err := strconv.ParseUint(kv[0], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("invalid ifIndex in %q: %w", part, err)
			}
			w := 1
			if len(kv) > 1 {
				if parsed, err := strconv.Atoi(kv[1]); err == nil && parsed > 0 {
					w = parsed
				}
			}
			weights[uint32(idx64)] = w
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	var out []domain.NICInfo
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if filter {
			if _, ok := weights[uint32(iface.Index)]; !ok {
				continue
			}
		}

		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var ipv4 net.IP
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok {
				if v4 := ipnet.IP.To4(); v4 != nil && !v4.IsLinkLocalUnicast() {
					ipv4 = v4
					break
				}
			}
		}
		if ipv4 == nil {
			continue
		}

		w := 1
		if custom, ok := weights[uint32(iface.Index)]; ok {
			w = custom
		}
		out = append(out, domain.NICInfo{
			IfIndex:   uint32(iface.Index),
			Name:      iface.Name,
			Alias:     iface.Name,
			MAC:       iface.HardwareAddr.String(),
			IPv4:      ipv4,
			Enabled:   true,
			Weight:    w,
			AuthState: domain.AuthStateOnline,
		})
	}
	return out, nil
}

func runBenchmark(httpProxyAddr, targetURL string, concurrency, total int, eng *mux.Engine) {
	proxyURL, _ := url.Parse("http://" + httpProxyAddr)
	client := &http.Client{
		Transport: &http.Transport{
			Proxy:             http.ProxyURL(proxyURL),
			DisableKeepAlives: true,
		},
		Timeout: 20 * time.Second,
	}

	var okCount, errCount, totalBytes atomic.Int64
	jobs := make(chan int, total)
	for i := 0; i < total; i++ {
		jobs <- i
	}
	close(jobs)

	start := time.Now()
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				resp, err := client.Get(targetURL)
				if err != nil {
					errCount.Add(1)
					continue
				}
				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				totalBytes.Add(n)
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)
	mbps := float64(totalBytes.Load()*8) / elapsed.Seconds() / 1_000_000

	fmt.Printf("\n=== Benchmark Result ===\n")
	fmt.Printf("  OK=%d  Err=%d  Bytes=%d  Elapsed=%s  Aggregate=%.2f Mbps\n",
		okCount.Load(), errCount.Load(), totalBytes.Load(), elapsed.Round(time.Millisecond), mbps)
	printStats(eng)
}

func printStats(eng *mux.Engine) {
	stats := eng.Pool.SnapshotStats()
	for _, s := range stats {
		fmt.Printf("  [ifIndex=%-3d] Active=%-3d Total=%-5d Fail=%-3d Rx=%dB Tx=%dB RTT=%dms\n",
			s.IfIndex, s.ActiveConns, s.TotalConns, s.FailedConns, s.RxBytes, s.TxBytes, s.LatencyMs)
	}
}
