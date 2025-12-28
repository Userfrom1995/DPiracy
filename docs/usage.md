# Usage Guide

## Command Line Interface

### C Engine (dpiracy)

#### Basic Usage
```bash
sudo ./build/dpiracy -i <interface>
```

#### Available Flags
- `-i <interface>` - Network interface to monitor (required)
  - Linux: `eth0`, `wlan0`, `lo`
  - Windows: `"Wi-Fi"`, `"Ethernet"`, `"Local Area Connection"`
- `-o <directory>` - Output directory for JSON files (default: `./output`)
- `-l <file>` - Log to file (writes all console output to the given file)
- `-s` - Silent mode (no console output; still writes files and logs if `-l` is used)
- `-h` - Show help message

#### Examples
```bash
# Linux
sudo ./build/dpiracy -i eth0
sudo ./build/dpiracy -i wlan0 -o /tmp/dpi_output

# Logging and silent
sudo ./build/dpiracy -i eth0 -l dpiracy.log
sudo ./build/dpiracy -i eth0 -s -l /var/log/dpiracy.log

# Windows (MSYS2)
./build/dpiracy.exe -i "Wi-Fi"
./build/dpiracy.exe -i "Ethernet" -o /tmp/output -l dpiracy.log
```

### Go Dashboard

#### Available Modes
```bash
cd dashboard
go run . -mode <mode> [options]
```

#### Dashboard Flags
- `-mode <mode>` - Dashboard mode (required)
  - `terminal` - Terminal-based interface
  - `web` - Web-based interface
  - `both` - Both terminal and web
- `-port <port>` - Web server port (default: 8080)
- `-refresh <seconds>` - Terminal refresh interval (default: 2)
- `-output <directory>` - Output directory containing JSON files (default: "../build/output")

#### Examples
```bash
# Terminal dashboard with 1-second refresh
go run . -mode terminal -refresh 1

# Web dashboard on port 9000
go run . -mode web -port 9000

# Both interfaces
go run . -mode both -refresh 1 -port 8080
```

## Complete Workflow

### Two-Terminal Setup
```bash
# Terminal 1: Start dashboard
cd dashboard
go run . -mode terminal -refresh 1

# Terminal 2: Start packet capture
cd build
sudo ./dpiracy -i eth0  # Linux
# OR
./dpiracy.exe -i "Wi-Fi"  # Windows
```

### Three-Terminal Setup (with traffic generation)
```bash
# Terminal 1: Dashboard
cd dashboard
go run . -mode terminal

# Terminal 2: Packet capture
cd build
sudo ./dpiracy -i eth0

# Terminal 3: Generate test traffic
curl http://google.com
ping -c 5 8.8.8.8
nslookup google.com
```

### Web Dashboard Setup
```bash
# Terminal 1: Web dashboard
cd dashboard
go run . -mode web -port 8080

# Terminal 2: Packet capture
cd build
sudo ./dpiracy -i eth0

# Open browser to: http://localhost:8080
```

## Understanding Output

### Terminal Dashboard
```
🏴‍☠️ DPiracy - Deep Packet Inspection Dashboard
═══════════════════════════════════════════════

📊 LIVE STATISTICS
─────────────────
Total Packets: 1.2K
Total Bytes:   2.0MB
Last Update:   15:30:45
Status:        🟢 ACTIVE

🔍 PROTOCOL DISTRIBUTION
────────────────────────
HTTP : 567 (45.5%)
HTTPS: 234 (18.8%)
DNS  : 123 (9.9%)
TCP  : 890 (71.4%)
UDP  : 357 (28.6%)
ICMP : 45 (3.6%)

🌐 NETWORK CONNECTIONS
──────────────────────
Status     │ Source IP     │ Destination  │ Application │ Protocol │ Device Port │ Server Port │ Packets
🟢 Active  │ 192.168.1.100 │ 8.8.8.8     │ dns.google  │ DNS      │ 54321       │ 53          │ 45
🟢 Active  │ 192.168.1.100 │ 142.250.191 │ google.com  │ HTTPS    │ 49152       │ 443         │ 234
🔴 Inactive│ 192.168.1.100 │ 93.184.216  │ example.com │ HTTP     │ 48901       │ 80          │ 12
```

### Web Dashboard Features

#### Main Dashboard
- **Real-time Connection Table** - Shows all active network connections
- **Protocol Statistics** - Visual breakdown of traffic types
- **Live Updates** - Automatic refresh every second via WebSocket

#### Connection Details (View Button)
When you click the **View** button for a connection with analysis data:

**If TShark analysis is available (100+ packets):**
- **Beautiful JSON Display** - Full TShark packet analysis with syntax highlighting
- **Collapse/Expand Toggle** - Switch between summary and detailed views  
- **Copy to Clipboard** - One-click JSON copying
- **Comprehensive Data** - Complete protocol stack breakdown

**If only basic analysis is available:**
- **Overview Tab** - Basic connection statistics and timing
- **Network Tab** - IP layer details (TTL, TOS, MAC addresses)  
- **Transport Tab** - TCP/UDP details (flags, window size, sequence numbers)
- **Application Tab** - Protocol-specific data (HTTP headers, TLS info, DNS queries)
- **Security Tab** - Port information (Device Port and Server Port)
- **Performance Tab** - Quality metrics (RTT, packet loss, jitter)

### Console Output
```
🏴‍☠️ DPiracy - Deep Packet Inspection Tool
Monitoring interface: eth0
Output directory: ./output
Press Ctrl+C to stop...

Starting packet capture on eth0...
Captured 10 packets, 1024 bytes
Captured 20 packets, 2048 bytes
Captured 30 packets, 4096 bytes
```

### JSON Files
- `output/stats.json` - Packet statistics and protocol breakdown
- `output/connections.json` - Active network connections with metadata

## Advanced Features

### TShark Integration
DPiracy automatically performs deep packet analysis using TShark:
- **Automatic Analysis** - Triggered every 100 packets per connection
- **Comprehensive Data** - Full protocol stack information
- **JSON Output** - Structured analysis data for easy parsing
- **Background Processing** - Non-blocking threaded analysis

### Port Analysis
The system now tracks both device and server ports:
- **Device Port** - Local port used by your device (ephemeral ports like 49152+)
- **Server Port** - Remote service port (well-known ports like 80, 443, 22, 53)
- **Flow Direction** - Understand traffic direction and service identification

### Analysis Files
For each connection with 100+ packets, analysis files are generated in `output/analysis/`:
- `{connection}.json` - Main TShark JSON analysis (displayed in web dashboard)

### Silent Mode and Logging
```bash
# Run silently with log file
sudo ./build/dpiracy -i eth0 -s -l /var/log/dpiracy.log

# Monitor log in real-time
tail -f /var/log/dpiracy.log
```

## Tips and Best Practices

### Performance
- Use `-refresh 1` for faster dashboard updates during testing
- Monitor high-traffic interfaces carefully (may generate large logs)
- Use specific output directories to organize captures
- TShark analysis runs in background threads for optimal performance

### Analysis
- **View Button** appears when analysis data is available for a connection
- **TShark JSON Analysis** shows complete protocol breakdown (for 100+ packet connections)
- **Tabbed View** shows basic analysis data (for connections with less analysis data)
- **Port Information** helps identify applications and services
- Use **Collapse/Expand** in JSON view for better readability

### Security
- Always run packet capture with appropriate privileges
- Be aware of privacy implications when monitoring network traffic
- Use in compliance with local network policies
- TShark analysis may contain sensitive protocol data

### Troubleshooting
- Check interface names with `ip link show` (Linux) or `ipconfig` (Windows)
- Ensure proper permissions for packet capture
- Verify JSON files are being created in output directory
- Check dashboard connectivity if web interface doesn't load
- Ensure TShark is installed for deep packet analysis
- Check analysis files in `output/analysis/` directory