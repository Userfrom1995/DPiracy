#ifndef COMMON_H
#define COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <pcap.h>
#include <cjson/cJSON.h>

// PCAP Management Configuration
#define MAX_PCAP_FILE_SIZE_MB 10        // Max 10MB per PCAP file
#define ANALYSIS_PACKET_INTERVAL 100    // Analyze every 100 packets (101st, 201st, 301st)
#define MAX_PCAP_FILES_PER_CONNECTION 3 // Keep only last 3 PCAP files per connection

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #include <io.h>
    #include <getopt.h>
    #include <windows.h>
    #include <process.h>
    #define sleep(x) Sleep((x)*1000)
    #define usleep(x) Sleep((x)/1000)
    #define pthread_t HANDLE
    #define pthread_mutex_t CRITICAL_SECTION
    #define pthread_create(thread, attr, func, arg) ((*thread = (HANDLE)_beginthreadex(NULL, 0, func, arg, 0, NULL)) == NULL)
    #define pthread_join(thread, retval) (WaitForSingleObject(thread, INFINITE) != WAIT_OBJECT_0)
    #define pthread_mutex_init(mutex, attr) InitializeCriticalSection(mutex)
    #define pthread_mutex_lock(mutex) EnterCriticalSection(mutex)
    #define pthread_mutex_unlock(mutex) LeaveCriticalSection(mutex)
    #define pthread_mutex_destroy(mutex) DeleteCriticalSection(mutex)
    
    // Define missing structures for Windows
    struct ip {
        unsigned char ip_hl:4;
        unsigned char ip_v:4;
        unsigned char ip_tos;
        unsigned short ip_len;
        unsigned short ip_id;
        unsigned short ip_off;
        unsigned char ip_ttl;
        unsigned char ip_p;
        unsigned short ip_sum;
        struct in_addr ip_src;
        struct in_addr ip_dst;
    };
    
    struct tcphdr {
        unsigned short th_sport;
        unsigned short th_dport;
        unsigned int th_seq;
        unsigned int th_ack;
        unsigned char th_x2:4;
        unsigned char th_off:4;
        unsigned char th_flags;
        unsigned short th_win;
        unsigned short th_sum;
        unsigned short th_urp;
    };
    
    struct udphdr {
        unsigned short uh_sport;
        unsigned short uh_dport;
        unsigned short uh_ulen;
        unsigned short uh_sum;
    };
    
    struct icmphdr {
        unsigned char type;
        unsigned char code;
        unsigned short checksum;
        union {
            struct {
                unsigned short id;
                unsigned short sequence;
            } echo;
            unsigned int gateway;
        } un;
    };
    
    struct ether_header {
        unsigned char ether_dhost[6];
        unsigned char ether_shost[6];
        unsigned short ether_type;
    };
    
    #define ETHERTYPE_IP 0x0800
    #define ETHERTYPE_IPV6 0x86DD
    #define ETHERTYPE_ARP 0x0806
    #define IPPROTO_ICMP 1
    #define IPPROTO_TCP 6
    #define IPPROTO_UDP 17
    #define IPPROTO_ICMPV6 58
    #define ICMP_ECHO 8
    #define ICMP_ECHOREPLY 0
    #define ICMP_DEST_UNREACH 3
    #define ICMP_TIME_EXCEEDED 11
    

    
#else
    #include <unistd.h>
    #include <pthread.h>
    #include <netinet/ip.h>
    #include <netinet/tcp.h>
    #include <netinet/udp.h>
    #include <netinet/ip_icmp.h>
    #include <netinet/ether.h>
    #include <arpa/inet.h>
    #include <sys/socket.h>
#endif

// Packet statistics structure
typedef struct {
    unsigned long total_packets;
    unsigned long total_bytes;
    unsigned long http_packets;
    unsigned long https_packets;
    unsigned long dns_packets;
    unsigned long tcp_packets;
    unsigned long udp_packets;
    unsigned long icmp_packets;
    unsigned long ipv6_packets;
    unsigned long arp_packets;
    unsigned long other_packets;
    time_t last_update;
} packet_stats_t;

// Enhanced analysis info (Wireshark-level detail)
typedef struct {
    // Application Layer
    char application[64];        // "YouTube", "Google DNS"
    char detailed_protocol[32];  // "QUIC", "HTTP/2", "TLS 1.3"
    char server_name[128];       // "*.googlevideo.com"
    char certificate_info[256];  // Certificate details
    char user_agent[256];        // HTTP User-Agent
    char http_host[128];         // HTTP Host header
    char http_method[16];        // GET, POST, etc.
    char http_uri[512];          // Request URI
    char http_response_code[8];  // 200, 404, etc.
    
    // Transport Layer Details
    int tcp_window_size;         // TCP window size
    int tcp_mss;                 // Maximum segment size
    char tcp_flags[32];          // SYN, ACK, FIN, etc.
    int tcp_seq_num;             // Sequence number
    int tcp_ack_num;             // Acknowledgment number
    int tcp_retransmissions;     // Retransmission count
    double rtt_ms;               // Round trip time
    
    // Network Layer Details
    int ip_ttl;                  // Time to live
    int ip_tos;                  // Type of service
    int ip_id;                   // IP identification
    char ip_flags[16];           // DF, MF flags
    int fragment_offset;         // Fragment offset
    int packet_size_min;         // Smallest packet
    int packet_size_max;         // Largest packet
    double packet_size_avg;      // Average packet size
    
    // Data Link Layer
    char src_mac[18];            // Source MAC address
    char dst_mac[18];            // Destination MAC address
    int vlan_id;                 // VLAN ID if present
    
    // Timing Analysis
    time_t first_seen;           // First packet timestamp
    time_t last_analysis;        // When was this enhanced
    double duration_seconds;     // Connection duration
    double packets_per_second;   // Packet rate
    double bytes_per_second;     // Byte rate
    
    // Geographic/Network Info
    char src_country[64];        // Source country (GeoIP)
    char dst_country[64];        // Destination country
    char src_asn[128];           // Source ASN
    char dst_asn[128];           // Destination ASN
    char src_organization[128];  // Source organization
    char dst_organization[128];  // Destination organization
    
    // Security Analysis
    int threat_level;            // 0=safe, 1=low, 2=medium, 3=high
    char threat_description[128]; // Description of threat
    int suspicious_patterns;     // Count of suspicious patterns
    char malware_family[64];     // If malware detected
    
    // Protocol-Specific Data
    char dns_queries[512];       // DNS queries made
    char tls_version[16];        // TLS version
    char tls_cipher[64];         // TLS cipher suite
    char tls_sni[128];           // Server Name Indication
    int ssh_version;             // SSH protocol version
    char ftp_commands[256];      // FTP commands seen
    
    // Quality of Service
    int jitter_ms;               // Network jitter
    double packet_loss_percent;  // Packet loss percentage
    int out_of_order_packets;    // Out of order count
    int duplicate_packets;       // Duplicate packet count
} enhanced_info_t;

// Packet for analysis queue
typedef struct {
    u_char data[2048];          // Packet data
    int length;                 // Packet length
    char src_ip[16];
    char dst_ip[16];
    int src_port;
    int dst_port;
    char basic_protocol[16];
    time_t timestamp;
    int priority;               // 0=high, 1=normal, 2=low
} queued_packet_t;

// Lock-free circular queue
typedef struct {
    queued_packet_t packets[1000];
    volatile int head;
    volatile int tail;
    volatile int count;
    pthread_mutex_t mutex;
} packet_queue_t;

// Forward declaration for linked list
struct connection_pcap_s;

// Connection PCAP structure for direct capture
typedef struct connection_pcap_s {
    char connection_key[64];        // "src_ip:port->dst_ip:port"
    char src_ip[16];
    char dst_ip[16];
    char dst_domain[256];
    int src_port;
    int dst_port;
    char protocol[8];
    
    // PCAP file management
    char pcap_filename[256];        // Current PCAP file path
    pcap_t* pcap_handle;           // PCAP handle for writing
    pcap_dumper_t* pcap_dumper;    // PCAP dumper for writing
    long pcap_file_size;           // Current PCAP file size in bytes
    int pcap_rotation_count;       // Number of rotations
    int packets_in_current_file;   // Packets in current PCAP file
    
    // Direct packet analysis (no PCAP files!)
    struct {
        u_char data[2048];          // Packet data
        int length;                 // Packet length
        time_t timestamp;           // When captured
        struct pcap_pkthdr header;  // PCAP header
    } packet_buffer[1000];          // Keep last 1000 packets in memory
    
    char analysis_filename[256];    // Analysis JSON file path
    
    // Connection statistics
    int packet_count;               // Total packets for this connection
    unsigned long bytes;            // Total bytes
    time_t first_seen;              // First packet timestamp
    time_t last_seen;               // Last packet timestamp
    int is_active;
    
    // Analysis tracking
    int analysis_count;             // How many 100-packet analyses completed
    int packets_since_analysis;     // Packets since last analysis
    int analysis_pending;           // Analysis in progress flag
    
    // Enhanced analysis data (from TShark)
    enhanced_info_t enhanced;
    
    // Linked list for hash table collision handling
    struct connection_pcap_s* next;
} connection_pcap_t;

// Connection info structure (for dashboard compatibility)
typedef struct {
    char src_ip[16];
    char dst_ip[16];
    char dst_domain[256];
    int src_port;
    int dst_port;
    char protocol[8];
    int packet_count;
    unsigned long bytes;
    time_t last_seen;
    int is_active;
    
    // Enhanced analysis data
    enhanced_info_t enhanced;
    int analysis_count;
    int needs_analysis;
} connection_info_t;

// Function declarations
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet);
void parse_packet(const u_char *packet, int packet_size);
void write_stats_to_json();
void init_stats();
char* resolve_hostname(const char* ip_address);
void update_connection_activity();
int compare_connections(const void *a, const void *b);

// PCAP connection management
void init_pcap_connection_system();
void cleanup_pcap_connection_system();
uint32_t calculate_connection_hash(const char* src_ip, const char* dst_ip, int src_port, int dst_port);
connection_pcap_t* get_or_create_pcap_connection(const char* src_ip, const char* dst_ip, int src_port, int dst_port, const char* protocol);
void queue_direct_packet_analysis(connection_pcap_t* conn, const u_char* packet, const struct pcap_pkthdr* header);
void* direct_analysis_thread(void* arg);
void analyze_specific_packet_with_tshark(connection_pcap_t* conn, int target_packet_number);
void parse_tshark_analysis_results(connection_pcap_t* conn);
void update_dashboard_connection_from_pcap(connection_pcap_t* pcap_conn);

void extract_all_fields_recursive(cJSON* json, const char* prefix, FILE* output);
void format_field_name(const char* field_name, char* formatted, size_t max_len);
int test_tshark_availability();

// Direct analysis thread data structure
typedef struct {
    connection_pcap_t* connection;
    int packet_number;
    u_char packet_data[2048];
    int packet_length;
    struct pcap_pkthdr packet_header;
    pthread_t thread_id;
} direct_analysis_thread_data_t;

// Threading functions
int init_analysis_system();
void cleanup_analysis_system();
int queue_packet_for_analysis(const u_char *packet, int length, const char* src_ip, const char* dst_ip, int src_port, int dst_port, const char* protocol, int priority);
void* analysis_thread_func(void* arg);
enhanced_info_t analyze_packet_with_tshark(queued_packet_t* packet);

// Global variables
extern packet_stats_t stats;
extern connection_info_t top_connections[50];
extern int connection_count;

// Threading globals
extern packet_queue_t analysis_queue;
extern pthread_t analysis_thread;
extern pthread_mutex_t connections_mutex;
extern pthread_mutex_t pcap_connections_mutex;
extern volatile int analysis_running;

// Global variables
extern packet_stats_t stats;
extern connection_info_t top_connections[50];  // For dashboard compatibility
extern int connection_count;

// PCAP connection management
extern connection_pcap_t* connection_pcap_table[1024];  // Hash table for PCAP connections
extern int total_pcap_connections;

// Logging globals
extern int silent_mode;
extern FILE* log_file;

#endif