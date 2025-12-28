package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	var mode = flag.String("mode", "terminal", "Dashboard mode: terminal, web, or both")
	var port = flag.Int("port", 8080, "Web server port")
	var refresh = flag.Int("refresh", 2, "Refresh interval in seconds")
	var outputDir = flag.String("output", "../build/output", "Output directory containing JSON files")
	flag.Parse()

	fmt.Println("🏴‍☠️ DPiracy Go Dashboard")
	fmt.Println("========================")

	switch *mode {
	case "terminal":
		fmt.Printf("Starting terminal dashboard (reading from %s)...\n", *outputDir)
		startTerminalDashboard(*refresh, *outputDir)
	case "web":
		fmt.Printf("Starting web dashboard on port %d (reading from %s)...\n", *port, *outputDir)
		startWebDashboard(*port, *outputDir)
	case "both":
		fmt.Printf("Starting both terminal and web dashboard (port %d, reading from %s)...\n", *port, *outputDir)
		go startWebDashboard(*port, *outputDir)
		startTerminalDashboard(*refresh, *outputDir)
	default:
		fmt.Println("Invalid mode. Use: terminal, web, or both")
		os.Exit(1)
	}
}

func startTerminalDashboard(refreshInterval int, outputDir string) {
	terminal := NewTerminalDashboard(refreshInterval, outputDir)
	terminal.Start()
}

func startWebDashboard(port int, outputDir string) {
	web := NewWebDashboard(port, outputDir)
	web.Start()
}