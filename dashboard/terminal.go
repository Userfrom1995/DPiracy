package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/fatih/color"
	"github.com/olekukonko/tablewriter"
)

type TerminalDashboard struct {
	dataLoader      *DataLoader
	refreshInterval int
}

func NewTerminalDashboard(refreshInterval int, outputDir string) *TerminalDashboard {
	return &TerminalDashboard{
		dataLoader:      NewDataLoader(outputDir),
		refreshInterval: refreshInterval,
	}
}

func (td *TerminalDashboard) Start() error {
	// Clear screen initially
	td.clearScreen()

	for {
		data, err := td.dataLoader.LoadData()
		if err != nil {
			return err
		}

		td.clearScreen()
		td.displayHeader()
		td.displayStats(data)
		td.displayProtocols(data)
		td.displayConnections(data)
		td.displayFooter(data)

		time.Sleep(time.Duration(td.refreshInterval) * time.Second)
	}
}

func (td *TerminalDashboard) clearScreen() {
	cmd := exec.Command("clear")
	cmd.Stdout = os.Stdout
	cmd.Run()
}

func (td *TerminalDashboard) displayHeader() {
	title := color.New(color.FgCyan, color.Bold)
	subtitle := color.New(color.FgWhite)
	
	title.Println("🏴‍☠️ DPiracy - Deep Packet Inspection Dashboard")
	subtitle.Println("═══════════════════════════════════════════════")
	fmt.Println()
}

func (td *TerminalDashboard) displayStats(data *DashboardData) {
	statsColor := color.New(color.FgGreen, color.Bold)
	labelColor := color.New(color.FgWhite)
	valueColor := color.New(color.FgYellow, color.Bold)

	statsColor.Println("📊 LIVE STATISTICS")
	fmt.Println("─────────────────")

	labelColor.Print("Total Packets: ")
	valueColor.Printf("%s\n", formatNumber(data.Stats.Current.TotalPackets))

	labelColor.Print("Total Bytes:   ")
	valueColor.Printf("%s\n", formatBytes(data.Stats.Current.TotalBytes))

	labelColor.Print("Last Update:   ")
	if data.Stats.Current.Timestamp > 0 {
		updateTime := time.Unix(data.Stats.Current.Timestamp, 0)
		valueColor.Printf("%s\n", updateTime.Format("15:04:05"))
	} else {
		valueColor.Println("Never")
	}

	labelColor.Print("Status:        ")
	if data.IsActive {
		color.New(color.FgGreen, color.Bold).Println("🟢 ACTIVE")
	} else {
		color.New(color.FgRed, color.Bold).Println("🔴 WAITING FOR DATA")
	}

	fmt.Println()
}

func (td *TerminalDashboard) displayProtocols(data *DashboardData) {
	protocolColor := color.New(color.FgBlue, color.Bold)
	protocolColor.Println("🔍 PROTOCOL DISTRIBUTION")
	fmt.Println("────────────────────────")

	protocols := []struct {
		name  string
		count int64
		color *color.Color
	}{
		{"HTTP ", data.Stats.Protocols.HTTP, color.New(color.FgRed)},
		{"HTTPS", data.Stats.Protocols.HTTPS, color.New(color.FgGreen)},
		{"DNS  ", data.Stats.Protocols.DNS, color.New(color.FgYellow)},
		{"TCP  ", data.Stats.Protocols.TCP, color.New(color.FgCyan)},
		{"UDP  ", data.Stats.Protocols.UDP, color.New(color.FgMagenta)},
		{"ICMP ", data.Stats.Protocols.ICMP, color.New(color.FgBlue)},
		{"IPv6 ", data.Stats.Protocols.IPv6, color.New(color.FgHiCyan)},
		{"ARP  ", data.Stats.Protocols.ARP, color.New(color.FgHiYellow)},
		{"OTHER", data.Stats.Protocols.OTHER, color.New(color.FgWhite)},
	}

	total := data.Stats.Protocols.HTTP + data.Stats.Protocols.HTTPS + 
			 data.Stats.Protocols.DNS + data.Stats.Protocols.TCP + data.Stats.Protocols.UDP + 
			 data.Stats.Protocols.ICMP + data.Stats.Protocols.IPv6 + data.Stats.Protocols.ARP + data.Stats.Protocols.OTHER

	for _, proto := range protocols {
		percentage := float64(0)
		if total > 0 {
			percentage = float64(proto.count) / float64(total) * 100
		}

		proto.color.Printf("%s: ", proto.name)
		fmt.Printf("%s (%.1f%%)\n", formatNumber(proto.count), percentage)
	}

	fmt.Println()
}

func (td *TerminalDashboard) displayConnections(data *DashboardData) {
	connColor := color.New(color.FgMagenta, color.Bold)
	connColor.Println("🌐 NETWORK CONNECTIONS")
	fmt.Println("──────────────────────")

	if len(data.Connections.TopConnections) == 0 {
		color.New(color.FgYellow).Println("No connections detected yet...")
		fmt.Println()
		return
	}

	table := tablewriter.NewWriter(os.Stdout)
	table.SetHeader([]string{"Status", "Source IP", "Destination", "Application", "Protocol", "Device Port", "Server Port", "Packets"})
	table.SetBorder(false)
	table.SetHeaderAlignment(tablewriter.ALIGN_LEFT)
	table.SetAlignment(tablewriter.ALIGN_LEFT)
	table.SetCenterSeparator("")
	table.SetColumnSeparator(" │ ")
	table.SetRowSeparator("─")
	table.SetHeaderLine(false)

	for _, conn := range data.Connections.TopConnections {
		status := "🔴 Inactive"
		if conn.IsActive {
			status = "🟢 Active"
		}
		
		// Use enhanced application name if available
		application := conn.Application
		if application == "" || application == "Unknown" {
			application = conn.DstIP
		}
		
		// Truncate long application names
		if len(application) > 15 {
			application = application[:12] + "..."
		}
		
		// Enhanced protocol display
		protocol := conn.DetailedProtocol
		if protocol == "" {
			protocol = conn.Protocol
		}
		
		// Format destination with domain
		destination := conn.DstIP
		if conn.DstDomain != "" && conn.DstDomain != conn.DstIP {
			domain := conn.DstDomain
			if len(domain) > 25 {
				domain = domain[:22] + "..."
			}
			destination = fmt.Sprintf("%s\n(%s)", conn.DstIP, domain)
		}

		table.Append([]string{
			status,
			conn.SrcIP,
			destination,
			application,
			protocol,
			fmt.Sprintf("%d", conn.DevicePort),
			fmt.Sprintf("%d", conn.ServerPort),
			formatNumber(int64(conn.PacketCount)),
		})
	}

	table.Render()
	fmt.Println()
}

func (td *TerminalDashboard) displayFooter(data *DashboardData) {
	footerColor := color.New(color.FgWhite, color.Faint)
	
	fmt.Println(strings.Repeat("─", 60))
	footerColor.Printf("Last refresh: %s | Press Ctrl+C to exit\n", 
		data.LastUpdate.Format("15:04:05"))
}