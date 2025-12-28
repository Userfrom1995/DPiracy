package main

import "time"

// Stats represents the packet statistics
type Stats struct {
	Current struct {
		Timestamp    int64 `json:"timestamp"`
		TotalPackets int64 `json:"total_packets"`
		TotalBytes   int64 `json:"total_bytes"`
	} `json:"current"`
	Protocols struct {
		HTTP  int64 `json:"HTTP"`
		HTTPS int64 `json:"HTTPS"`
		DNS   int64 `json:"DNS"`
		TCP   int64 `json:"TCP"`
		UDP   int64 `json:"UDP"`
		ICMP  int64 `json:"ICMP"`
		IPv6  int64 `json:"IPv6"`
		ARP   int64 `json:"ARP"`
		OTHER int64 `json:"OTHER"`
	} `json:"protocols"`
}

// Connection represents a network connection
type Connection struct {
	SrcIP       string `json:"src_ip"`
	DstIP       string `json:"dst_ip"`
	DstDomain   string `json:"dst_domain"`
	SrcPort     int    `json:"src_port"`
	DstPort     int    `json:"dst_port"`
	Protocol    string `json:"protocol"`
	PacketCount int    `json:"packet_count"`
	Bytes       int64  `json:"bytes"`
	LastSeen    int64  `json:"last_seen"`
	IsActive    bool   `json:"is_active"`
	
	// Enhanced analysis data - Application Layer
	Application      string `json:"application"`
	DetailedProtocol string `json:"detailed_protocol"`
	ServerName       string `json:"server_name"`
	CertificateInfo  string `json:"certificate_info"`
	UserAgent        string `json:"user_agent"`
	HTTPHost         string `json:"http_host"`
	HTTPMethod       string `json:"http_method"`
	HTTPURI          string `json:"http_uri"`
	HTTPResponseCode string `json:"http_response_code"`
	
	// Transport Layer
	TCPWindowSize      int    `json:"tcp_window_size"`
	TCPMSS             int    `json:"tcp_mss"`
	TCPFlags           string `json:"tcp_flags"`
	TCPSeqNum          int    `json:"tcp_seq_num"`
	TCPAckNum          int    `json:"tcp_ack_num"`
	TCPRetransmissions int    `json:"tcp_retransmissions"`
	RTTMS              float64 `json:"rtt_ms"`
	
	// Network Layer
	IPTTL          int     `json:"ip_ttl"`
	IPTOS          int     `json:"ip_tos"`
	IPFlags        string  `json:"ip_flags"`
	FragmentOffset int     `json:"fragment_offset"`
	PacketSizeMin  int     `json:"packet_size_min"`
	PacketSizeMax  int     `json:"packet_size_max"`
	PacketSizeAvg  float64 `json:"packet_size_avg"`
	
	// Data Link Layer
	SrcMAC string `json:"src_mac"`
	DstMAC string `json:"dst_mac"`
	VLANID int    `json:"vlan_id"`
	
	// Timing Analysis
	FirstSeen        int64   `json:"first_seen"`
	DurationSeconds  float64 `json:"duration_seconds"`
	PacketsPerSecond float64 `json:"packets_per_second"`
	BytesPerSecond   float64 `json:"bytes_per_second"`
	
	// Geographic Info
	SrcCountry      string `json:"src_country"`
	DstCountry      string `json:"dst_country"`
	SrcASN          string `json:"src_asn"`
	DstASN          string `json:"dst_asn"`
	SrcOrganization string `json:"src_organization"`
	DstOrganization string `json:"dst_organization"`
	
	// Port Information
	DevicePort int `json:"device_port"`
	ServerPort int `json:"server_port"`
	
	// Protocol-Specific Data
	DNSQueries string `json:"dns_queries"`
	TLSVersion string `json:"tls_version"`
	TLSCipher  string `json:"tls_cipher"`
	TLSSNI     string `json:"tls_sni"`
	SSHVersion int    `json:"ssh_version"`
	FTPCommands string `json:"ftp_commands"`
	
	// Quality of Service
	JitterMS            int     `json:"jitter_ms"`
	PacketLossPercent   float64 `json:"packet_loss_percent"`
	OutOfOrderPackets   int     `json:"out_of_order_packets"`
	DuplicatePackets    int     `json:"duplicate_packets"`
	
	AnalysisCount int `json:"analysis_count"`
}

// ConnectionsData represents the connections JSON structure
type ConnectionsData struct {
	TopConnections []Connection `json:"top_connections"`
}

// DashboardData combines all data for display
type DashboardData struct {
	Stats       Stats
	Connections ConnectionsData
	LastUpdate  time.Time
	IsActive    bool
}