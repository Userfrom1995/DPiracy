#include "../include/parser.h"
#include <stdlib.h>
#include <limits.h>

#ifdef _WIN32
    // Windows-specific includes already in common.h
#else
    #include <netinet/ether.h>
    #include <netinet/ip_icmp.h>
    #include <netdb.h>
    #include <sys/socket.h>
#endif

// IPv6 header structure
struct ipv6_header {
    unsigned int version:4;
    unsigned int traffic_class:8;
    unsigned int flow_label:20;
    unsigned short payload_length;
    unsigned char next_header;
    unsigned char hop_limit;
    unsigned char src_addr[16];
    unsigned char dst_addr[16];
};

// ARP header structure  
struct arp_header {
    unsigned short hardware_type;
    unsigned short protocol_type;
    unsigned char hardware_len;
    unsigned char protocol_len;
    unsigned short operation;
    unsigned char sender_mac[6];
    unsigned char sender_ip[4];
    unsigned char target_mac[6];
    unsigned char target_ip[4];
};

void init_stats() {
    memset(&stats, 0, sizeof(packet_stats_t));
    memset(top_connections, 0, sizeof(top_connections));
    connection_count = 0;
}

// Initialize PCAP connection system
void init_pcap_connection_system() {
    memset(connection_pcap_table, 0, sizeof(connection_pcap_table));
    total_pcap_connections = 0;
    
    if (pthread_mutex_init(&pcap_connections_mutex, NULL) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to initialize PCAP connections mutex\n");
                fflush(log_file);
            } else {
                printf("Failed to initialize PCAP connections mutex\n");
            }
        }
    }
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "PCAP connection system initialized\n");
            fflush(log_file);
        } else {
            printf("PCAP connection system initialized\n");
        }
    }
}

// Cleanup PCAP connection system
void cleanup_pcap_connection_system() {
    pthread_mutex_lock(&pcap_connections_mutex);
    
    for (int i = 0; i < 1024; i++) {
        connection_pcap_t* conn = connection_pcap_table[i];
        while (conn) {
            connection_pcap_t* next = conn->next; // Proper linked list traversal
            
            // No PCAP files to close - just free memory
            
            free(conn);
            conn = next;
        }
        connection_pcap_table[i] = NULL;
    }
    
    pthread_mutex_unlock(&pcap_connections_mutex);
    pthread_mutex_destroy(&pcap_connections_mutex);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "PCAP connection system cleaned up\n");
            fflush(log_file);
        } else {
            printf("PCAP connection system cleaned up\n");
        }
    }
}

// Calculate hash for connection
uint32_t calculate_connection_hash(const char* src_ip, const char* dst_ip, int src_port, int dst_port) {
    uint32_t hash = 0;
    
    // Simple hash function
    for (int i = 0; src_ip[i]; i++) hash = hash * 31 + src_ip[i];
    for (int i = 0; dst_ip[i]; i++) hash = hash * 31 + dst_ip[i];
    hash = hash * 31 + src_port;
    hash = hash * 31 + dst_port;
    
    return hash;
}





// Find or create PCAP connection
connection_pcap_t* get_or_create_pcap_connection(const char* src_ip, const char* dst_ip, 
                                                int src_port, int dst_port, const char* protocol) {
    uint32_t hash = calculate_connection_hash(src_ip, dst_ip, src_port, dst_port);
    int index = hash % 1024;
    
    pthread_mutex_lock(&pcap_connections_mutex);

    
    // Look for existing connection
    connection_pcap_t* conn = connection_pcap_table[index];
    while (conn) {
        if (strcmp(conn->src_ip, src_ip) == 0 && 
            strcmp(conn->dst_ip, dst_ip) == 0 &&
            conn->src_port == src_port && 
            conn->dst_port == dst_port) {
            pthread_mutex_unlock(&pcap_connections_mutex);
            return conn;
        }
        conn = conn->next; // Proper linked list traversal
    }
    
    // Create new connection
    conn = (connection_pcap_t*)malloc(sizeof(connection_pcap_t));
    memset(conn, 0, sizeof(connection_pcap_t));
    
    // Initialize connection data
    strncpy(conn->src_ip, src_ip, 15);
    strncpy(conn->dst_ip, dst_ip, 15);
    strncpy(conn->protocol, protocol, 7);
    conn->src_port = src_port;
    conn->dst_port = dst_port;
    conn->first_seen = time(NULL);
    conn->last_seen = time(NULL);
    conn->is_active = 1;
    
    // Create connection key and filenames (sanitize for filesystem)
    snprintf(conn->connection_key, sizeof(conn->connection_key), 
             "%s_%d_%s_%d", src_ip, src_port, dst_ip, dst_port);
    
    // Replace dots with underscores for valid filenames
    for (int i = 0; conn->connection_key[i]; i++) {
        if (conn->connection_key[i] == '.') {
            conn->connection_key[i] = '_';
        }
    }
    
    snprintf(conn->analysis_filename, sizeof(conn->analysis_filename),
             "output/analysis/%s.json", conn->connection_key);
    
    // Initialize packet buffer
    memset(conn->packet_buffer, 0, sizeof(conn->packet_buffer));
    
    // Resolve domain name
    char* domain = resolve_hostname(dst_ip);
    strncpy(conn->dst_domain, domain, 255);
    conn->dst_domain[255] = '\0';
    
    // Initialize enhanced data
    memset(&conn->enhanced, 0, sizeof(enhanced_info_t));
    strncpy(conn->enhanced.application, "Unknown", 63);
    strncpy(conn->enhanced.detailed_protocol, protocol, 31);
    conn->enhanced.threat_level = 0;
    conn->enhanced.first_seen = conn->first_seen;
    
    // No PCAP files needed anymore!
    
    // Add to hash table (proper linked list)
    conn->next = connection_pcap_table[index];
    connection_pcap_table[index] = conn;
    total_pcap_connections++;
    
    pthread_mutex_unlock(&pcap_connections_mutex);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Created PCAP connection: %s -> %s\n", conn->connection_key, conn->pcap_filename);
            fflush(log_file);
        } else {
            printf("Created PCAP connection: %s -> %s\n", conn->connection_key, conn->pcap_filename);
        }
    }
    
    return conn;
}

// Initialize analysis system
int init_analysis_system() {
    // Initialize queue
    memset(&analysis_queue, 0, sizeof(packet_queue_t));
    analysis_queue.head = 0;
    analysis_queue.tail = 0;
    analysis_queue.count = 0;
    
    // Initialize mutexes
    if (pthread_mutex_init(&analysis_queue.mutex, NULL) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to initialize queue mutex\n");
                fflush(log_file);
            } else {
                printf("Failed to initialize queue mutex\n");
            }
        }
        return -1;
    }
    
    if (pthread_mutex_init(&connections_mutex, NULL) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to initialize connections mutex\n");
                fflush(log_file);
            } else {
                printf("Failed to initialize connections mutex\n");
            }
        }
        pthread_mutex_destroy(&analysis_queue.mutex);
        return -1;
    }
    
    // Start analysis thread
    analysis_running = 1;
    if (pthread_create(&analysis_thread, NULL, analysis_thread_func, NULL) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to create analysis thread\n");
                fflush(log_file);
            } else {
                printf("Failed to create analysis thread\n");
            }
        }
        pthread_mutex_destroy(&analysis_queue.mutex);
        pthread_mutex_destroy(&connections_mutex);
        return -1;
    }
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Analysis system initialized successfully\n");
            fflush(log_file);
        } else {
            printf("Analysis system initialized successfully\n");
        }
    }
    return 0;
}

// Cleanup analysis system
void cleanup_analysis_system() {
    // Stop analysis thread
    analysis_running = 0;
    pthread_join(analysis_thread, NULL);
    
    // Cleanup mutexes
    pthread_mutex_destroy(&analysis_queue.mutex);
    pthread_mutex_destroy(&connections_mutex);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Analysis system cleaned up\n");
            fflush(log_file);
        } else {
            printf("Analysis system cleaned up\n");
        }
    }
}

// Queue packet for analysis (ultra-fast)
int queue_packet_for_analysis(const u_char *packet, int length, const char* src_ip, const char* dst_ip, int src_port, int dst_port, const char* protocol, int priority) {
    pthread_mutex_lock(&analysis_queue.mutex);
    
    // Check if queue is full
    if (analysis_queue.count >= 1000) {
        pthread_mutex_unlock(&analysis_queue.mutex);
        return 0; // Queue full, drop packet
    }
    
    // Add packet to queue
    queued_packet_t* queued = &analysis_queue.packets[analysis_queue.tail];
    
    // Copy packet data (limit to 2048 bytes)
    int copy_length = (length > 2048) ? 2048 : length;
    memcpy(queued->data, packet, copy_length);
    queued->length = copy_length;
    
    // Copy connection info
    strncpy(queued->src_ip, src_ip, 15);
    strncpy(queued->dst_ip, dst_ip, 15);
    strncpy(queued->basic_protocol, protocol, 15);
    queued->src_port = src_port;
    queued->dst_port = dst_port;
    queued->timestamp = time(NULL);
    queued->priority = priority;
    
    // Update queue pointers
    analysis_queue.tail = (analysis_queue.tail + 1) % 1000;
    analysis_queue.count++;
    
    pthread_mutex_unlock(&analysis_queue.mutex);
    return 1; // Success
}

char* resolve_hostname(const char* ip_address) {
    static char hostname[256];
    struct sockaddr_in sa;
    char host[NI_MAXHOST];
    
    // Initialize the sockaddr_in structure
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    
    // Convert IP string to binary form
    if (inet_pton(AF_INET, ip_address, &sa.sin_addr) != 1) {
        strncpy(hostname, ip_address, 255);
        hostname[255] = '\0';
        return hostname;
    }
    
    // Perform reverse DNS lookup
    int result = getnameinfo((struct sockaddr*)&sa, sizeof(sa), 
                            host, sizeof(host), NULL, 0, NI_NAMEREQD);
    
    if (result == 0) {
        strncpy(hostname, host, 255);
        hostname[255] = '\0';
    } else {
        // If reverse DNS fails, return the IP address
        strncpy(hostname, ip_address, 255);
        hostname[255] = '\0';
    }
    
    return hostname;
}

void parse_ipv6(const u_char *packet, int offset) {
    struct ipv6_header *ipv6_header = (struct ipv6_header *)(packet + offset);
    
    // Convert IPv6 addresses to string format
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    
    inet_ntop(AF_INET6, ipv6_header->src_addr, src_ip, INET6_ADDRSTRLEN);
    inet_ntop(AF_INET6, ipv6_header->dst_addr, dst_ip, INET6_ADDRSTRLEN);
    
    int next_offset = offset + sizeof(struct ipv6_header);
    
    // Parse based on next header (similar to IPv4 protocol field)
    switch (ipv6_header->next_header) {
        case IPPROTO_TCP:
            stats.tcp_packets++;
            parse_tcp(packet, next_offset, src_ip, dst_ip);
            break;
        case IPPROTO_UDP:
            stats.udp_packets++;
            parse_udp(packet, next_offset, src_ip, dst_ip);
            break;
        case IPPROTO_ICMPV6:
            stats.icmp_packets++;
            // Treat ICMPv6 similar to ICMP for now
            update_connection_stats(src_ip, dst_ip, 0, 0, "ICMPv6", 0);
            break;
        default:
            // Other IPv6 protocols
            char protocol[16];
            snprintf(protocol, sizeof(protocol), "IPv6-%d", ipv6_header->next_header);
            update_connection_stats(src_ip, dst_ip, 0, 0, protocol, 0);
            break;
    }
}

void parse_arp(const u_char *packet, int offset) {
    struct arp_header *arp_header = (struct arp_header *)(packet + offset);
    
    // Convert ARP addresses to string format
    char sender_ip[INET_ADDRSTRLEN];
    char target_ip[INET_ADDRSTRLEN];
    
    inet_ntop(AF_INET, arp_header->sender_ip, sender_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, arp_header->target_ip, target_ip, INET_ADDRSTRLEN);
    
    // Determine ARP operation
    unsigned short operation = ntohs(arp_header->operation);
    char protocol[16];
    
    switch (operation) {
        case 1:
            snprintf(protocol, sizeof(protocol), "ARP-REQ");
            break;
        case 2:
            snprintf(protocol, sizeof(protocol), "ARP-REPLY");
            break;
        default:
            snprintf(protocol, sizeof(protocol), "ARP-%d", operation);
            break;
    }
    
    // Track ARP connections
    update_connection_stats(sender_ip, target_ip, 0, 0, protocol, 0);
}

// Background analysis thread
void* analysis_thread_func(void* arg) {
    (void)arg; // Suppress unused parameter warning
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Analysis thread started\n");
            fflush(log_file);
        } else {
            printf("Analysis thread started\n");
        }
    }
    
    while (analysis_running) {
        queued_packet_t packet;
        int has_packet = 0;
        
        // Dequeue packet (thread-safe)
        pthread_mutex_lock(&analysis_queue.mutex);
        if (analysis_queue.count > 0) {
            packet = analysis_queue.packets[analysis_queue.head];
            analysis_queue.head = (analysis_queue.head + 1) % 1000;
            analysis_queue.count--;
            has_packet = 1;
        }
        pthread_mutex_unlock(&analysis_queue.mutex);
        
        if (has_packet) {
            // Perform detailed analysis (this is slow but in background)
            enhanced_info_t enhanced = analyze_packet_with_tshark(&packet);
            
            // Update connection with enhanced info (thread-safe)
            pthread_mutex_lock(&connections_mutex);
            for (int i = 0; i < connection_count; i++) {
                if (strcmp(top_connections[i].src_ip, packet.src_ip) == 0 &&
                    strcmp(top_connections[i].dst_ip, packet.dst_ip) == 0 &&
                    top_connections[i].dst_port == packet.dst_port) {
                    
                    // Update enhanced info
                    top_connections[i].enhanced = enhanced;
                    top_connections[i].analysis_count++;
                    break;
                }
            }
            pthread_mutex_unlock(&connections_mutex);
        } else {
            // No packets to analyze, sleep briefly
            usleep(10000); // 10ms
        }
    }
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Analysis thread stopped\n");
            fflush(log_file);
        } else {
            printf("Analysis thread stopped\n");
        }
    }
    return NULL;
}

// Add these new parsing functions before analyze_packet_with_tshark

// Parse HTTP headers from payload
void parse_http_headers(const u_char *payload, int payload_len, enhanced_info_t *enhanced) {
    if (payload_len < 10) return; // Minimum HTTP request size
    
    char *http_data = (char*)payload;
    
    // Extract HTTP method and URI
    if (strncmp(http_data, "GET ", 4) == 0) {
        strncpy(enhanced->http_method, "GET", 15);
        char *uri_start = http_data + 4;
        char *uri_end = strchr(uri_start, ' ');
        if (uri_end) {
            int uri_len = uri_end - uri_start;
            if (uri_len > 255) uri_len = 255;
            strncpy(enhanced->http_uri, uri_start, uri_len);
            enhanced->http_uri[uri_len] = '\0';
        }
    } else if (strncmp(http_data, "POST ", 5) == 0) {
        strncpy(enhanced->http_method, "POST", 15);
        char *uri_start = http_data + 5;
        char *uri_end = strchr(uri_start, ' ');
        if (uri_end) {
            int uri_len = uri_end - uri_start;
            if (uri_len > 255) uri_len = 255;
            strncpy(enhanced->http_uri, uri_start, uri_len);
            enhanced->http_uri[uri_len] = '\0';
        }
    } else if (strncmp(http_data, "PUT ", 4) == 0) {
        strncpy(enhanced->http_method, "PUT", 15);
    } else if (strncmp(http_data, "DELETE ", 7) == 0) {
        strncpy(enhanced->http_method, "DELETE", 15);
    }
    
    // Extract Host header
    char *host_header = strstr(http_data, "Host: ");
    if (host_header && (host_header - http_data) < payload_len - 6) {
        char *host_start = host_header + 6;
        char *host_end = strstr(host_start, "\r\n");
        if (!host_end) host_end = strstr(host_start, "\n");
        if (host_end) {
            int host_len = host_end - host_start;
            if (host_len > 255) host_len = 255;
            strncpy(enhanced->http_host, host_start, host_len);
            enhanced->http_host[host_len] = '\0';
        }
    }
    
    // Extract User-Agent
    char *ua_header = strstr(http_data, "User-Agent: ");
    if (ua_header && (ua_header - http_data) < payload_len - 12) {
        char *ua_start = ua_header + 12;
        char *ua_end = strstr(ua_start, "\r\n");
        if (!ua_end) ua_end = strstr(ua_start, "\n");
        if (ua_end) {
            int ua_len = ua_end - ua_start;
            if (ua_len > 255) ua_len = 255;
            strncpy(enhanced->user_agent, ua_start, ua_len);
            enhanced->user_agent[ua_len] = '\0';
            
            // Detect application from User-Agent
            if (strstr(enhanced->user_agent, "Chrome")) {
                strncpy(enhanced->application, "Google Chrome", 63);
            } else if (strstr(enhanced->user_agent, "Firefox")) {
                strncpy(enhanced->application, "Mozilla Firefox", 63);
            } else if (strstr(enhanced->user_agent, "Safari") && !strstr(enhanced->user_agent, "Chrome")) {
                strncpy(enhanced->application, "Safari", 63);
            } else if (strstr(enhanced->user_agent, "Edge")) {
                strncpy(enhanced->application, "Microsoft Edge", 63);
            } else {
                strncpy(enhanced->application, "Web Browser", 63);
            }
        }
    }
}

void analyze_tcp_details(const u_char *packet, int tcp_offset, enhanced_info_t *enhanced) {
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + tcp_offset);
    
    // Extract TCP details
    enhanced->tcp_window_size = ntohs(tcp_header->th_win);
    enhanced->tcp_seq_num = ntohl(tcp_header->th_seq);
    enhanced->tcp_ack_num = ntohl(tcp_header->th_ack);
    
    // Parse TCP flags
    char flags[64] = "";
    if (tcp_header->th_flags & 0x02) strcat(flags, "SYN ");
    if (tcp_header->th_flags & 0x10) strcat(flags, "ACK ");
    if (tcp_header->th_flags & 0x01) strcat(flags, "FIN ");
    if (tcp_header->th_flags & 0x04) strcat(flags, "RST ");
    if (tcp_header->th_flags & 0x08) strcat(flags, "PSH ");
    if (tcp_header->th_flags & 0x20) strcat(flags, "URG ");
    
    // Remove trailing space
    int len = strlen(flags);
    if (len > 0 && flags[len-1] == ' ') {
        flags[len-1] = '\0';
    }
    
    // Fix: Use correct array size (31 instead of 63)
    strncpy(enhanced->tcp_flags, flags, 31);
    enhanced->tcp_flags[31] = '\0';
}

// Parse TLS/SSL handshake
void parse_tls_handshake(const u_char *payload, int payload_len, enhanced_info_t *enhanced) {
    if (payload_len < 5) return;
    
    uint8_t content_type = payload[0];
    uint16_t version = ntohs(*(uint16_t*)(payload + 1));
    uint16_t length = ntohs(*(uint16_t*)(payload + 3));
    
    // Check for TLS handshake (content_type = 22)
    if (content_type == 22 && length > 0 && length < payload_len) {
        // TLS version detection
        switch (version) {
            case 0x0301:
                strncpy(enhanced->tls_version, "TLS 1.0", 15);
                break;
            case 0x0302:
                strncpy(enhanced->tls_version, "TLS 1.1", 15);
                break;
            case 0x0303:
                strncpy(enhanced->tls_version, "TLS 1.2", 15);
                break;
            case 0x0304:
                strncpy(enhanced->tls_version, "TLS 1.3", 15);
                break;
            default:
                snprintf(enhanced->tls_version, 15, "TLS 0x%04X", version);
                break;
        }
        
        // Check if it's a Client Hello (handshake type = 1)
        if (payload_len > 5) {
            uint8_t handshake_type = payload[5];
            if (handshake_type == 1) {
                // This is a Client Hello - could parse SNI here
                strncpy(enhanced->detailed_protocol, "TLS Client Hello", 31);
                
                // Parse Client Hello for more details
                parse_client_hello(payload + 5, payload_len - 5, enhanced);
            } else if (handshake_type == 2) {
                strncpy(enhanced->detailed_protocol, "TLS Server Hello", 31);
            }
        }
        
        strncpy(enhanced->application, "Secure Web Browser", 63);
    } else if (content_type == 23) {
        // Application data
        strncpy(enhanced->detailed_protocol, "TLS Application Data", 31);
    }
}

// Parse Client Hello for SNI and cipher suites
void parse_client_hello(const u_char *handshake, int len, enhanced_info_t *enhanced) {
    if (len < 38) return; // Minimum Client Hello size
    
    // Skip handshake header (4 bytes) + version (2) + random (32)
    int offset = 38;
    
    if (offset >= len) return;
    
    // Skip session ID
    uint8_t session_id_len = handshake[offset];
    offset += 1 + session_id_len;
    
    if (offset + 2 >= len) return;
    
    // Skip cipher suites
    uint16_t cipher_suites_len = ntohs(*(uint16_t*)(handshake + offset));
    offset += 2 + cipher_suites_len;
    
    if (offset + 1 >= len) return;
    
    // Skip compression methods
    uint8_t compression_len = handshake[offset];
    offset += 1 + compression_len;
    
    if (offset + 2 >= len) return;
    
    // Parse extensions
    uint16_t extensions_len = ntohs(*(uint16_t*)(handshake + offset));
    offset += 2;
    
    // Look for SNI extension (type 0)
    int extensions_end = offset + extensions_len;
    while (offset + 4 < extensions_end && offset + 4 < len) {
        uint16_t ext_type = ntohs(*(uint16_t*)(handshake + offset));
        uint16_t ext_len = ntohs(*(uint16_t*)(handshake + offset + 2));
        offset += 4;
        
        if (ext_type == 0 && ext_len > 5 && offset + ext_len <= len) {
            // SNI extension found
            parse_sni_extension(handshake + offset, ext_len, enhanced);
            break;
        }
        
        offset += ext_len;
    }
}

// Parse SNI (Server Name Indication) from TLS extension
void parse_sni_extension(const u_char *sni_data, int sni_len, enhanced_info_t *enhanced) {
    if (sni_len < 5) return;
    
    // Skip server name list length (2 bytes)
    int offset = 2;
    
    if (offset + 3 >= sni_len) return;
    
    // Check server name type (should be 0 for hostname)
    uint8_t name_type = sni_data[offset];
    if (name_type != 0) return;
    
    offset += 1;
    
    // Get server name length
    uint16_t name_len = ntohs(*(uint16_t*)(sni_data + offset));
    offset += 2;
    
    if (offset + name_len > sni_len || name_len > 255) return;
    
    // Extract server name (hostname)
    strncpy(enhanced->http_host, (char*)(sni_data + offset), name_len);
    enhanced->http_host[name_len] = '\0';
    
    // Detect application from hostname
    if (strstr(enhanced->http_host, "google.com") || strstr(enhanced->http_host, "youtube.com")) {
        strncpy(enhanced->application, "Google Service", 63);
    } else if (strstr(enhanced->http_host, "facebook.com") || strstr(enhanced->http_host, "instagram.com")) {
        strncpy(enhanced->application, "Meta Service", 63);
    } else if (strstr(enhanced->http_host, "twitter.com") || strstr(enhanced->http_host, "x.com")) {
        strncpy(enhanced->application, "X (Twitter)", 63);
    } else if (strstr(enhanced->http_host, "github.com")) {
        strncpy(enhanced->application, "GitHub", 63);
    } else if (strstr(enhanced->http_host, "microsoft.com") || strstr(enhanced->http_host, "office.com")) {
        strncpy(enhanced->application, "Microsoft Service", 63);
    }
}

// Parse DNS queries
void parse_dns_query(const u_char *payload, int payload_len, enhanced_info_t *enhanced) {
    if (payload_len < 12) return; // Minimum DNS header size
    
    // DNS header analysis
    uint16_t flags = ntohs(*(uint16_t*)(payload + 2));
    uint16_t questions = ntohs(*(uint16_t*)(payload + 4));
    uint16_t answers = ntohs(*(uint16_t*)(payload + 6));
    (void)answers; // Ignore answers for now, focus on queries
    
    // Check if it's a query (QR bit = 0) or response (QR bit = 1)
    if (flags & 0x8000) {
        strncpy(enhanced->detailed_protocol, "DNS Response", 31);
    } else {
        strncpy(enhanced->detailed_protocol, "DNS Query", 31);
    }
    
    if (questions > 0) {
        // Parse first question
        int offset = 12; // Skip DNS header
        char domain[256] = "";
        int domain_offset = 0;
        
        // Parse DNS name format (length-prefixed labels)
        while (offset < payload_len && payload[offset] != 0 && domain_offset < 250) {
            uint8_t label_len = payload[offset++];
            
            // Check for compression (top 2 bits set)
            if ((label_len & 0xC0) == 0xC0) {
                // Compressed name - stop parsing
                break;
            }
            
            if (label_len > 63 || offset + label_len > payload_len) {
                break; // Invalid label
            }
            
            // Add dot separator if not first label
            if (domain_offset > 0 && domain_offset < 255) {
                domain[domain_offset++] = '.';
            }
            
            // Copy label
            for (int i = 0; i < label_len && domain_offset < 255 && offset < payload_len; i++) {
                domain[domain_offset++] = payload[offset++];
            }
        }
        domain[domain_offset] = '\0';
        
        if (strlen(domain) > 0) {
            strncpy(enhanced->dns_queries, domain, 511);
            enhanced->dns_queries[511] = '\0';
            
            // Detect service type from domain
            if (strstr(domain, "google.com") || strstr(domain, "googleapis.com")) {
                strncpy(enhanced->application, "Google DNS", 63);
            } else if (strstr(domain, "facebook.com") || strstr(domain, "fbcdn.net")) {
                strncpy(enhanced->application, "Facebook DNS", 63);
            } else if (strstr(domain, "cloudflare.com") || strstr(domain, "cdnjs.com")) {
                strncpy(enhanced->application, "Cloudflare DNS", 63);
            } else if (strstr(domain, "microsoft.com") || strstr(domain, "live.com")) {
                strncpy(enhanced->application, "Microsoft DNS", 63);
            } else {
                strncpy(enhanced->application, "DNS Resolver", 63);
            }
        }
    }
}

enhanced_info_t analyze_packet_with_tshark(queued_packet_t* packet) {
    enhanced_info_t enhanced;
    memset(&enhanced, 0, sizeof(enhanced_info_t));
    
    // Set defaults
    strncpy(enhanced.application, "Unknown", 63);
    strncpy(enhanced.detailed_protocol, packet->basic_protocol, 31);
    enhanced.threat_level = 0;
    enhanced.last_analysis = time(NULL);
    enhanced.first_seen = packet->timestamp;
    
    // Skip if no packet data - FIX: Cast to int
    if (packet->length < (int)(sizeof(struct ether_header) + sizeof(struct ip))) {
        return enhanced;
    }
    
    // Parse Ethernet header
    struct ether_header *eth_header = (struct ether_header *)packet->data;
    snprintf(enhanced.src_mac, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             eth_header->ether_shost[0], eth_header->ether_shost[1],
             eth_header->ether_shost[2], eth_header->ether_shost[3],
             eth_header->ether_shost[4], eth_header->ether_shost[5]);
    
    snprintf(enhanced.dst_mac, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             eth_header->ether_dhost[0], eth_header->ether_dhost[1],
             eth_header->ether_dhost[2], eth_header->ether_dhost[3],
             eth_header->ether_dhost[4], eth_header->ether_dhost[5]);
    
    // Check if it's IPv4
    if (ntohs(eth_header->ether_type) != ETHERTYPE_IP) {
        return enhanced; // Not IPv4, return basic info
    }
    
    // Parse IP header
    struct ip *ip_header = (struct ip *)(packet->data + sizeof(struct ether_header));
    enhanced.ip_ttl = ip_header->ip_ttl;
    enhanced.ip_tos = ip_header->ip_tos;
    
    int ip_header_len = ip_header->ip_hl * 4;
    int total_header_len = sizeof(struct ether_header) + ip_header_len;
    
    // Protocol-specific parsing
    if (strcmp(packet->basic_protocol, "HTTP") == 0) {
        // FIX: Cast to int
        if (packet->length > total_header_len + (int)sizeof(struct tcphdr)) {
            analyze_tcp_details(packet->data, sizeof(struct ether_header) + ip_header_len, &enhanced);
            
            int tcp_header_len = ((struct tcphdr*)(packet->data + sizeof(struct ether_header) + ip_header_len))->th_off * 4;
            int payload_offset = total_header_len + tcp_header_len;
            
            if (packet->length > payload_offset) {
                parse_http_headers(packet->data + payload_offset, packet->length - payload_offset, &enhanced);
                
                // Set application if not already set by User-Agent parsing
                if (strcmp(enhanced.application, "Unknown") == 0) {
                    strncpy(enhanced.application, "Web Browser", 63);
                }
            }
        }
    } else if (strcmp(packet->basic_protocol, "HTTPS") == 0) {
        // FIX: Cast to int
        if (packet->length > total_header_len + (int)sizeof(struct tcphdr)) {
            analyze_tcp_details(packet->data, sizeof(struct ether_header) + ip_header_len, &enhanced);
            
            int tcp_header_len = ((struct tcphdr*)(packet->data + sizeof(struct ether_header) + ip_header_len))->th_off * 4;
            int payload_offset = total_header_len + tcp_header_len;
            
            if (packet->length > payload_offset) {
                parse_tls_handshake(packet->data + payload_offset, packet->length - payload_offset, &enhanced);
                
                // Set application if not already set by SNI parsing
                if (strcmp(enhanced.application, "Unknown") == 0) {
                    strncpy(enhanced.application, "Secure Web", 63);
                }
            }
        }
    } else if (strcmp(packet->basic_protocol, "DNS") == 0) {
        // FIX: Cast to int
        if (packet->length > total_header_len + (int)sizeof(struct udphdr)) {
            int payload_offset = total_header_len + sizeof(struct udphdr);
            parse_dns_query(packet->data + payload_offset, packet->length - payload_offset, &enhanced);
            
            // Set application if not already set by domain parsing
            if (strcmp(enhanced.application, "Unknown") == 0) {
                strncpy(enhanced.application, "DNS Resolver", 63);
            }
        }
    } else if (strcmp(packet->basic_protocol, "QUIC") == 0) {
        strncpy(enhanced.application, "Modern Web Service", 63);
        strncpy(enhanced.detailed_protocol, "QUIC/HTTP3", 31);
    } else if (strncmp(packet->basic_protocol, "TCP-", 4) == 0) {
        // FIX: Cast to int
        if (packet->length > total_header_len + (int)sizeof(struct tcphdr)) {
            analyze_tcp_details(packet->data, sizeof(struct ether_header) + ip_header_len, &enhanced);
            strncpy(enhanced.application, "TCP Application", 63);
        }
    }
    
    // Enhanced heuristics for known services
    if (strcmp(packet->basic_protocol, "HTTPS") == 0) {
        if (packet->dst_port == 443) {
            // Check for known services by IP patterns
            if (strstr(packet->dst_ip, "142.250") || strstr(packet->dst_ip, "172.217")) {
                if (strcmp(enhanced.application, "Unknown") == 0) {
                    strncpy(enhanced.application, "Google Service", 63);
                }
            } else if (strstr(packet->dst_ip, "31.13") || strstr(packet->dst_ip, "157.240")) {
                if (strcmp(enhanced.application, "Unknown") == 0) {
                    strncpy(enhanced.application, "Meta Service", 63);
                }
            }
        }
    }
    
    return enhanced;
}

void update_connection_activity() {
    time_t current_time = time(NULL);
    
    for (int i = 0; i < connection_count; i++) {
        // Mark connection as inactive if no activity for 30 seconds
        if (current_time - top_connections[i].last_seen > 30) {
            top_connections[i].is_active = 0;
        } else {
            top_connections[i].is_active = 1;
        }
    }
}

int compare_connections(const void *a, const void *b) {
    const connection_info_t *conn_a = (const connection_info_t *)a;
    const connection_info_t *conn_b = (const connection_info_t *)b;
    
    // Sort by activity status first (active connections first)
    if (conn_a->is_active != conn_b->is_active) {
        return conn_b->is_active - conn_a->is_active;
    }
    
    // Then sort by packet count (higher first) - this will show high-traffic UDP streams at top
    if (conn_b->packet_count != conn_a->packet_count) {
        return conn_b->packet_count - conn_a->packet_count;
    }
    
    // Finally sort by last seen (most recent first)
    return (int)(conn_b->last_seen - conn_a->last_seen);
}

void parse_ethernet(const u_char *packet) {
    struct ether_header *eth_header = (struct ether_header *)packet;
    unsigned short ether_type = ntohs(eth_header->ether_type);
    
    // Parse based on ethernet type
    switch (ether_type) {
        case ETHERTYPE_IP:
            // IPv4 packet
            parse_ip(packet, sizeof(struct ether_header));
            break;
        case ETHERTYPE_IPV6:
            // IPv6 packet
            stats.ipv6_packets++;
            parse_ipv6(packet, sizeof(struct ether_header));
            break;
        case ETHERTYPE_ARP:
            // ARP packet
            stats.arp_packets++;
            parse_arp(packet, sizeof(struct ether_header));
            break;
        default:
            // Other protocols (PPPoE, VLAN, etc.)
            stats.other_packets++;
            break;
    }
}

void parse_ip(const u_char *packet, int offset) {
    struct ip *ip_header = (struct ip *)(packet + offset);
    
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];
    
    inet_ntop(AF_INET, &(ip_header->ip_src), src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), dst_ip, INET_ADDRSTRLEN);
    
    int ip_header_length = ip_header->ip_hl * 4;
    int next_offset = offset + ip_header_length;
    
    // Parse based on protocol
    switch (ip_header->ip_p) {
        case IPPROTO_TCP:
            stats.tcp_packets++;
            parse_tcp(packet, next_offset, src_ip, dst_ip);
            break;
        case IPPROTO_UDP:
            stats.udp_packets++;
            parse_udp(packet, next_offset, src_ip, dst_ip);
            break;
        case IPPROTO_ICMP:
            stats.icmp_packets++;
            parse_icmp(packet, next_offset, src_ip, dst_ip);
            break;
        default:
            break;
    }
}

void parse_tcp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip) {
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + offset);
    
    int src_port = ntohs(tcp_header->th_sport);
    int dst_port = ntohs(tcp_header->th_dport);
    
    // Identify common protocols by port
    if (dst_port == 80 || src_port == 80) {
        stats.http_packets++;
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "HTTP", 0);
    } else if (dst_port == 443 || src_port == 443) {
        stats.https_packets++;
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "HTTPS", 0);
    } else if (dst_port == 22 || src_port == 22) {
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "SSH", 0);
    } else if (dst_port == 21 || src_port == 21) {
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "FTP", 0);
    } else if (dst_port == 25 || src_port == 25) {
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "SMTP", 0);
    } else {
        // Show as TCP with port number for identification
        char tcp_protocol[16];
        snprintf(tcp_protocol, sizeof(tcp_protocol), "TCP-%d", dst_port);
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, tcp_protocol, 0);
    }
}

void parse_udp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip) {
    struct udphdr *udp_header = (struct udphdr *)(packet + offset);
    
    int src_port = ntohs(udp_header->uh_sport);
    int dst_port = ntohs(udp_header->uh_dport);
    
    // Identify UDP protocols
    if (dst_port == 53 || src_port == 53) {
        stats.dns_packets++;
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "DNS", 0);
    } else if (dst_port == 443 || src_port == 443) {
        // QUIC (HTTP/3) - Used by YouTube, Google, etc.
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "QUIC", 0);
    } else if (dst_port == 80 || src_port == 80) {
        // HTTP over UDP (rare but possible)
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "HTTP-UDP", 0);
    } else if ((dst_port >= 1024 && dst_port <= 65535) || (src_port >= 1024 && src_port <= 65535)) {
        // High ports often used for streaming, WebRTC, P2P
        char udp_protocol[16];
        if (dst_port >= 49152 || src_port >= 49152) {
            // Dynamic/private ports - likely streaming
            snprintf(udp_protocol, sizeof(udp_protocol), "STREAM-%d", dst_port > src_port ? dst_port : src_port);
        } else {
            // Registered ports
            snprintf(udp_protocol, sizeof(udp_protocol), "UDP-%d", dst_port);
        }
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, udp_protocol, 0);
    } else {
        // Generic UDP for system ports
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, "UDP", 0);
    }
}

void parse_icmp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip) {
    struct icmphdr *icmp_header = (struct icmphdr *)(packet + offset);
    
    // ICMP doesn't have ports, so we use type and code as identifiers
    int icmp_type = icmp_header->type;
    int icmp_code = icmp_header->code;
    
    // Create a descriptive protocol string based on ICMP type
    char protocol[16];
    switch (icmp_type) {
        case ICMP_ECHO:
            snprintf(protocol, sizeof(protocol), "PING");
            break;
        case ICMP_ECHOREPLY:
            snprintf(protocol, sizeof(protocol), "PONG");
            break;
        case ICMP_DEST_UNREACH:
            snprintf(protocol, sizeof(protocol), "ICMP-UNREACH");
            break;
        case ICMP_TIME_EXCEEDED:
            snprintf(protocol, sizeof(protocol), "ICMP-TIMEOUT");
            break;
        default:
            snprintf(protocol, sizeof(protocol), "ICMP-%d", icmp_type);
            break;
    }
    
    // Use ICMP type as "port" for connection tracking
    update_connection_stats(src_ip, dst_ip, icmp_type, icmp_code, protocol, 0);
}

void update_connection_stats(const char* src_ip, const char* dst_ip, int src_port, int dst_port, const char* protocol, int bytes) {
    (void)bytes; // Will be used for byte tracking later
    time_t current_time = time(NULL);
    
    // Check if connection already exists
    for (int i = 0; i < connection_count && i < 50; i++) {
        if (strcmp(top_connections[i].src_ip, src_ip) == 0 && 
            strcmp(top_connections[i].dst_ip, dst_ip) == 0 &&
            top_connections[i].dst_port == dst_port) {
            
            // Update existing connection
            top_connections[i].packet_count++;
            top_connections[i].last_seen = current_time;
            top_connections[i].is_active = 1;
            
            // Enhanced analysis is now handled in packet_handler
            
            // Update activity status for all connections
            update_connection_activity();
            
            // Sort connections (active first)
            qsort(top_connections, connection_count, sizeof(connection_info_t), compare_connections);
            return;
        }
    }
    
    // Add new connection if we have space
    if (connection_count < 50) {
        strncpy(top_connections[connection_count].src_ip, src_ip, 15);
        strncpy(top_connections[connection_count].dst_ip, dst_ip, 15);
        strncpy(top_connections[connection_count].protocol, protocol, 7);
        
        // Resolve domain name for destination IP
        char* domain = resolve_hostname(dst_ip);
        strncpy(top_connections[connection_count].dst_domain, domain, 255);
        top_connections[connection_count].dst_domain[255] = '\0';
        
        top_connections[connection_count].src_port = src_port;
        top_connections[connection_count].dst_port = dst_port;
        top_connections[connection_count].packet_count = 1;
        top_connections[connection_count].bytes = 0;
        top_connections[connection_count].last_seen = current_time;
        top_connections[connection_count].is_active = 1;
        
        // Initialize enhanced data with default values
        memset(&top_connections[connection_count].enhanced, 0, sizeof(enhanced_info_t));
        strncpy(top_connections[connection_count].enhanced.application, "Unknown", 63);
        strncpy(top_connections[connection_count].enhanced.detailed_protocol, protocol, 31);
        top_connections[connection_count].enhanced.threat_level = 0;
        top_connections[connection_count].enhanced.first_seen = current_time;
        top_connections[connection_count].analysis_count = 0;
        
        connection_count++;
        
        // Sort connections after adding new one
        qsort(top_connections, connection_count, sizeof(connection_info_t), compare_connections);
    }
}

// Analysis thread data structure
typedef struct {
    connection_pcap_t* connection;
    int analysis_packet_number;  // Which packet to analyze (101, 201, 301, etc.)
    pthread_t thread_id;
} tshark_analysis_thread_data_t;

// Queue direct packet analysis (no PCAP files needed!)
void queue_direct_packet_analysis(connection_pcap_t* conn, const u_char* packet, const struct pcap_pkthdr* header) {
    // Create thread data
    direct_analysis_thread_data_t* thread_data = malloc(sizeof(direct_analysis_thread_data_t));
    thread_data->connection = conn;
    thread_data->packet_number = conn->packet_count;
    
    // Copy packet data for analysis (limit to buffer size for safety)
    int copy_length = (header->len > 2048) ? 2048 : header->len;
    thread_data->packet_length = copy_length;
    if (copy_length > 0) {
        memcpy(thread_data->packet_data, packet, copy_length);
    }
    memcpy(&thread_data->packet_header, header, sizeof(struct pcap_pkthdr));
    
    // Start analysis in background thread
    if (pthread_create(&thread_data->thread_id, NULL, direct_analysis_thread, thread_data) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to create direct analysis thread for %s\n", conn->connection_key);
                fflush(log_file);
            } else {
                printf("Failed to create direct analysis thread for %s\n", conn->connection_key);
            }
        }
        free(thread_data);
        conn->analysis_pending = 0;
    } else {
        // Detach thread so it cleans up automatically
        pthread_detach(thread_data->thread_id);
    }
}

// TShark analysis thread function
void* tshark_analysis_thread(void* arg) {
    tshark_analysis_thread_data_t* data = (tshark_analysis_thread_data_t*)arg;
    connection_pcap_t* conn = data->connection;
    int target_packet = data->analysis_packet_number;
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "TShark analysis thread started for %s (packet %d)\n", 
                   conn->connection_key, target_packet);
            fflush(log_file);
        } else {
            printf("TShark analysis thread started for %s (packet %d)\n", 
                   conn->connection_key, target_packet);
        }
    }
    
    // Perform the analysis
    analyze_specific_packet_with_tshark(conn, target_packet);
    
    // Mark analysis as complete
    conn->analysis_pending = 0;
    conn->analysis_count++;
    
    // Update dashboard connection
    update_dashboard_connection_from_pcap(conn);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "TShark analysis thread completed for %s (analysis #%d)\n", 
                   conn->connection_key, conn->analysis_count);
            fflush(log_file);
        } else {
            printf("TShark analysis thread completed for %s (analysis #%d)\n", 
                   conn->connection_key, conn->analysis_count);
        }
    }
    
    free(data);
    return NULL;
}

// Analyze specific packet with TShark (101st, 201st, 301st, etc.)
void analyze_specific_packet_with_tshark(connection_pcap_t* conn, int target_packet_number) {
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Starting TShark analysis for connection: %s (packet #%d)\n", 
                   conn->connection_key, target_packet_number);
            fprintf(log_file, "PCAP file: %s\n", conn->pcap_filename);
            fprintf(log_file, "Analysis file: %s\n", conn->analysis_filename);
            fflush(log_file);
        } else {
            printf("Starting TShark analysis for connection: %s (packet #%d)\n", 
                   conn->connection_key, target_packet_number);
            printf("PCAP file: %s\n", conn->pcap_filename);
            printf("Analysis file: %s\n", conn->analysis_filename);
        }
    }
    
    // Check if PCAP file exists and has content
    FILE* pcap_check = fopen(conn->pcap_filename, "r");
    if (!pcap_check) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "ERROR: PCAP file does not exist: %s\n", conn->pcap_filename);
                fflush(log_file);
            } else {
                printf("ERROR: PCAP file does not exist: %s\n", conn->pcap_filename);
            }
        }
        conn->analysis_pending = 0;
        return;
    }
    
    fseek(pcap_check, 0, SEEK_END);
    long file_size = ftell(pcap_check);
    fclose(pcap_check);
    
    if (file_size < 24) { // PCAP header is 24 bytes minimum
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "ERROR: PCAP file too small (%ld bytes): %s\n", file_size, conn->pcap_filename);
                fflush(log_file);
            } else {
                printf("ERROR: PCAP file too small (%ld bytes): %s\n", file_size, conn->pcap_filename);
            }
        }
        conn->analysis_pending = 0;
        return;
    }
    
    // Build TShark command with error output
    char cmd[2048];
    char error_file[300];
    snprintf(error_file, sizeof(error_file), "%s.error", conn->analysis_filename);
    
    // Analyze the specific target packet (101st, 201st, 301st, etc.)
    // This gives us full protocol analysis of the exact packet we want
    snprintf(cmd, sizeof(cmd),
        "tshark -r %s -T json -Y \"frame.number == %d\" "
        "> %s 2> %s", 
        conn->pcap_filename, target_packet_number, 
        conn->analysis_filename, error_file);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Executing TShark command: %s\n", cmd);
            fflush(log_file);
        } else {
            printf("Executing TShark command: %s\n", cmd);
        }
    }
    
    // Execute TShark
    int result = system(cmd);
    
    // Check for errors
    FILE* error_check = fopen(error_file, "r");
    if (error_check) {
        fseek(error_check, 0, SEEK_END);
        long error_size = ftell(error_check);
        if (error_size > 0) {
            fseek(error_check, 0, SEEK_SET);
            char error_msg[512];
            size_t bytes_read = fread(error_msg, 1, sizeof(error_msg)-1, error_check);
            error_msg[bytes_read] = '\0';
            
            if (!silent_mode) {
                if (log_file) {
                    fprintf(log_file, "TShark error for %s: %s\n", conn->connection_key, error_msg);
                    fflush(log_file);
                } else {
                    printf("TShark error for %s: %s\n", conn->connection_key, error_msg);
                }
            }
        }
        fclose(error_check);
        unlink(error_file); // Clean up error file
    }
    
    if (result == 0) {
        // Check if analysis file was created
        FILE* analysis_check = fopen(conn->analysis_filename, "r");
        if (analysis_check) {
            fseek(analysis_check, 0, SEEK_END);
            long analysis_size = ftell(analysis_check);
            fclose(analysis_check);
            
            if (analysis_size > 0) {
                // Parse TShark JSON results
                parse_tshark_analysis_results(conn);
                conn->analysis_count++;
                conn->analysis_pending = 0;
                
                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "TShark analysis completed for connection: %s (Analysis #%d, %ld bytes)\n", 
                               conn->connection_key, conn->analysis_count, analysis_size);
                        fflush(log_file);
                    } else {
                        printf("TShark analysis completed for connection: %s (Analysis #%d, %ld bytes)\n", 
                               conn->connection_key, conn->analysis_count, analysis_size);
                    }
                }
                
                // Update dashboard connection with enhanced data
                update_dashboard_connection_from_pcap(conn);
                
                // Analysis complete - no additional reports needed
            } else {
                conn->analysis_pending = 0;
                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "TShark produced empty analysis file for connection: %s\n", conn->connection_key);
                        fflush(log_file);
                    } else {
                        printf("TShark produced empty analysis file for connection: %s\n", conn->connection_key);
                    }
                }
            }
        } else {
            conn->analysis_pending = 0;
            if (!silent_mode) {
                if (log_file) {
                    fprintf(log_file, "TShark failed to create analysis file for connection: %s\n", conn->connection_key);
                    fflush(log_file);
                } else {
                    printf("TShark failed to create analysis file for connection: %s\n", conn->connection_key);
                }
            }
        }
    } else {
        conn->analysis_pending = 0;
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "TShark command failed (exit code: %d) for connection: %s\n", result, conn->connection_key);
                fflush(log_file);
            } else {
                printf("TShark command failed (exit code: %d) for connection: %s\n", result, conn->connection_key);
            }
        }
    }
}

// Parse TShark JSON analysis results - Extract EVERYTHING available
void parse_tshark_analysis_results(connection_pcap_t* conn) {
    FILE* file = fopen(conn->analysis_filename, "r");
    if (!file) {
        return;
    }
    
    // Read entire file
    fseek(file, 0, SEEK_END);
    long file_size = ftell(file);
    fseek(file, 0, SEEK_SET);
    
    char* json_data = malloc(file_size + 1);
    size_t bytes_read = fread(json_data, 1, file_size, file);
    json_data[bytes_read] = '\0';
    fclose(file);
    
    if (bytes_read != (size_t)file_size) {
        free(json_data);
        return;
    }
    
    // Parse JSON
    cJSON* json = cJSON_Parse(json_data);
    if (!json) {
        free(json_data);
        return;
    }
    
    // Only keep the main analysis file - no raw file needed
    
    // Reset enhanced data for new analysis
    memset(&conn->enhanced, 0, sizeof(enhanced_info_t));
    conn->enhanced.first_seen = conn->first_seen;
    conn->enhanced.last_analysis = time(NULL);
    
    // Initialize with defaults
    strncpy(conn->enhanced.application, "Unknown", 63);
    strncpy(conn->enhanced.detailed_protocol, conn->protocol, 31);
    conn->enhanced.threat_level = 0;
    
    // Parse JSON array of packets
    if (cJSON_IsArray(json)) {
        int array_size = cJSON_GetArraySize(json);
        int packet_count = 0;
        double total_packet_size = 0;
        int min_size = INT_MAX, max_size = 0;
        
        for (int i = 0; i < array_size && i < 100; i++) {
            cJSON* packet_json = cJSON_GetArrayItem(json, i);
            if (!packet_json) continue;
            
            cJSON* layers = cJSON_GetObjectItem(packet_json, "_source");
            if (!layers) continue;
            
            cJSON* layers_obj = cJSON_GetObjectItem(layers, "layers");
            if (!layers_obj) continue;
            
            packet_count++;
            
            // Parse frame information
            cJSON* frame = cJSON_GetObjectItem(layers_obj, "frame");
            if (frame) {
                cJSON* frame_len = cJSON_GetObjectItem(frame, "frame.len");
                if (frame_len && cJSON_IsString(frame_len)) {
                    int size = atoi(frame_len->valuestring);
                    total_packet_size += size;
                    if (size < min_size) min_size = size;
                    if (size > max_size) max_size = size;
                }
            }
            
            // Parse Ethernet layer
            cJSON* eth = cJSON_GetObjectItem(layers_obj, "eth");
            if (eth) {
                cJSON* src_mac = cJSON_GetObjectItem(eth, "eth.src");
                cJSON* dst_mac = cJSON_GetObjectItem(eth, "eth.dst");
                if (src_mac && cJSON_IsString(src_mac) && strlen(conn->enhanced.src_mac) == 0) {
                    strncpy(conn->enhanced.src_mac, src_mac->valuestring, 17);
                }
                if (dst_mac && cJSON_IsString(dst_mac) && strlen(conn->enhanced.dst_mac) == 0) {
                    strncpy(conn->enhanced.dst_mac, dst_mac->valuestring, 17);
                }
            }
            
            // Parse IP layer
            cJSON* ip = cJSON_GetObjectItem(layers_obj, "ip");
            if (ip) {
                cJSON* ttl = cJSON_GetObjectItem(ip, "ip.ttl");
                cJSON* tos = cJSON_GetObjectItem(ip, "ip.tos");
                if (ttl && cJSON_IsString(ttl)) {
                    conn->enhanced.ip_ttl = atoi(ttl->valuestring);
                }
                if (tos && cJSON_IsString(tos)) {
                    conn->enhanced.ip_tos = atoi(tos->valuestring);
                }
            }
            
            // Parse TCP layer
            cJSON* tcp = cJSON_GetObjectItem(layers_obj, "tcp");
            if (tcp) {
                cJSON* flags = cJSON_GetObjectItem(tcp, "tcp.flags");
                cJSON* window = cJSON_GetObjectItem(tcp, "tcp.window_size");
                cJSON* seq = cJSON_GetObjectItem(tcp, "tcp.seq");
                cJSON* ack = cJSON_GetObjectItem(tcp, "tcp.ack");
                
                if (flags && cJSON_IsString(flags)) {
                    int flag_val = strtol(flags->valuestring, NULL, 16);
                    char flag_str[32] = "";
                    if (flag_val & 0x02) strcat(flag_str, "SYN ");
                    if (flag_val & 0x10) strcat(flag_str, "ACK ");
                    if (flag_val & 0x01) strcat(flag_str, "FIN ");
                    if (flag_val & 0x04) strcat(flag_str, "RST ");
                    if (flag_val & 0x08) strcat(flag_str, "PSH ");
                    if (flag_val & 0x20) strcat(flag_str, "URG ");
                    
                    // Remove trailing space
                    int len = strlen(flag_str);
                    if (len > 0 && flag_str[len-1] == ' ') flag_str[len-1] = '\0';
                    
                    strncpy(conn->enhanced.tcp_flags, flag_str, 31);
                    conn->enhanced.tcp_flags[31] = '\0'; // Ensure null termination
                }
                
                if (window && cJSON_IsString(window)) {
                    conn->enhanced.tcp_window_size = atoi(window->valuestring);
                }
                if (seq && cJSON_IsString(seq)) {
                    conn->enhanced.tcp_seq_num = atoi(seq->valuestring);
                }
                if (ack && cJSON_IsString(ack)) {
                    conn->enhanced.tcp_ack_num = atoi(ack->valuestring);
                }
            }
            
            // Parse HTTP layer
            cJSON* http = cJSON_GetObjectItem(layers_obj, "http");
            if (http) {
                cJSON* method = cJSON_GetObjectItem(http, "http.request.method");
                cJSON* uri = cJSON_GetObjectItem(http, "http.request.uri");
                cJSON* host = cJSON_GetObjectItem(http, "http.host");
                cJSON* user_agent = cJSON_GetObjectItem(http, "http.user_agent");
                cJSON* response_code = cJSON_GetObjectItem(http, "http.response.code");
                
                if (method && cJSON_IsString(method)) {
                    strncpy(conn->enhanced.http_method, method->valuestring, 15);
                }
                if (uri && cJSON_IsString(uri)) {
                    strncpy(conn->enhanced.http_uri, uri->valuestring, 511);
                }
                if (host && cJSON_IsString(host)) {
                    strncpy(conn->enhanced.http_host, host->valuestring, 127);
                }
                if (user_agent && cJSON_IsString(user_agent)) {
                    strncpy(conn->enhanced.user_agent, user_agent->valuestring, 255);
                    
                    // Detect application from User-Agent
                    if (strstr(user_agent->valuestring, "Chrome")) {
                        strncpy(conn->enhanced.application, "Google Chrome", 63);
                    } else if (strstr(user_agent->valuestring, "Firefox")) {
                        strncpy(conn->enhanced.application, "Mozilla Firefox", 63);
                    } else if (strstr(user_agent->valuestring, "Safari") && !strstr(user_agent->valuestring, "Chrome")) {
                        strncpy(conn->enhanced.application, "Safari", 63);
                    } else {
                        strncpy(conn->enhanced.application, "Web Browser", 63);
                    }
                }
                if (response_code && cJSON_IsString(response_code)) {
                    strncpy(conn->enhanced.http_response_code, response_code->valuestring, 7);
                }
            }
            
            // Parse TLS layer
            cJSON* tls = cJSON_GetObjectItem(layers_obj, "tls");
            if (tls) {
                cJSON* sni = cJSON_GetObjectItem(tls, "tls.handshake.extensions_server_name");
                cJSON* version = cJSON_GetObjectItem(tls, "tls.handshake.version");
                
                if (sni && cJSON_IsString(sni)) {
                    strncpy(conn->enhanced.tls_sni, sni->valuestring, 127);
                    strncpy(conn->enhanced.http_host, sni->valuestring, 127); // Also use as host
                    
                    // Detect application from SNI
                    if (strstr(sni->valuestring, "google.com") || strstr(sni->valuestring, "youtube.com")) {
                        strncpy(conn->enhanced.application, "Google Service", 63);
                    } else if (strstr(sni->valuestring, "facebook.com") || strstr(sni->valuestring, "instagram.com")) {
                        strncpy(conn->enhanced.application, "Meta Service", 63);
                    } else if (strstr(sni->valuestring, "github.com")) {
                        strncpy(conn->enhanced.application, "GitHub", 63);
                    }
                }
                
                if (version && cJSON_IsString(version)) {
                    int ver = strtol(version->valuestring, NULL, 16);
                    switch (ver) {
                        case 0x0301: strncpy(conn->enhanced.tls_version, "TLS 1.0", 15); break;
                        case 0x0302: strncpy(conn->enhanced.tls_version, "TLS 1.1", 15); break;
                        case 0x0303: strncpy(conn->enhanced.tls_version, "TLS 1.2", 15); break;
                        case 0x0304: strncpy(conn->enhanced.tls_version, "TLS 1.3", 15); break;
                        default: snprintf(conn->enhanced.tls_version, 15, "TLS 0x%04X", ver); break;
                    }
                }
                
                if (strlen(conn->enhanced.application) == 0 || strcmp(conn->enhanced.application, "Unknown") == 0) {
                    strncpy(conn->enhanced.application, "Secure Web", 63);
                }
            }
            
            // Parse DNS layer
            cJSON* dns = cJSON_GetObjectItem(layers_obj, "dns");
            if (dns) {
                cJSON* qry_name = cJSON_GetObjectItem(dns, "dns.qry.name");
                if (qry_name && cJSON_IsString(qry_name)) {
                    strncpy(conn->enhanced.dns_queries, qry_name->valuestring, 511);
                    
                    // Detect DNS service
                    if (strstr(conn->dst_ip, "8.8.8.8") || strstr(conn->dst_ip, "8.8.4.4")) {
                        strncpy(conn->enhanced.application, "Google DNS", 63);
                    } else if (strstr(conn->dst_ip, "1.1.1.1") || strstr(conn->dst_ip, "1.0.0.1")) {
                        strncpy(conn->enhanced.application, "Cloudflare DNS", 63);
                    } else {
                        strncpy(conn->enhanced.application, "DNS Resolver", 63);
                    }
                }
            }
        }
        
        // Calculate packet size statistics
        if (packet_count > 0) {
            conn->enhanced.packet_size_avg = total_packet_size / packet_count;
            conn->enhanced.packet_size_min = (min_size == INT_MAX) ? 0 : min_size;
            conn->enhanced.packet_size_max = max_size;
        }
        
        // Calculate timing statistics
        time_t duration = conn->last_seen - conn->first_seen;
        conn->enhanced.duration_seconds = (double)duration;
        if (duration > 0) {
            conn->enhanced.packets_per_second = (double)conn->packet_count / duration;
            conn->enhanced.bytes_per_second = (double)conn->bytes / duration;
        }
    }
    
    cJSON_Delete(json);
    free(json_data);
}

// Update dashboard connection with PCAP connection data
void update_dashboard_connection_from_pcap(connection_pcap_t* pcap_conn) {
    pthread_mutex_lock(&connections_mutex);
    
    // Find matching dashboard connection
    for (int i = 0; i < connection_count; i++) {
        if (strcmp(top_connections[i].src_ip, pcap_conn->src_ip) == 0 &&
            strcmp(top_connections[i].dst_ip, pcap_conn->dst_ip) == 0 &&
            top_connections[i].dst_port == pcap_conn->dst_port) {
            
            // Update with enhanced data from TShark analysis
            top_connections[i].enhanced = pcap_conn->enhanced;
            top_connections[i].analysis_count = pcap_conn->analysis_count;
            break;
        }
    }
    
    pthread_mutex_unlock(&connections_mutex);
}

// Test TShark availability
int test_tshark_availability() {
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Testing TShark availability...\n");
            fflush(log_file);
        } else {
            printf("Testing TShark availability...\n");
        }
    }
    
    // Test if tshark command exists
    int result = system("which tshark > /dev/null 2>&1");
    if (result != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "ERROR: TShark not found. Please install with: sudo apt-get install tshark\n");
                fflush(log_file);
            } else {
                printf("ERROR: TShark not found. Please install with: sudo apt-get install tshark\n");
            }
        }
        return 0;
    }
    
    // Test tshark version
    result = system("tshark -v > /tmp/tshark_version.txt 2>&1");
    if (result == 0) {
        FILE* version_file = fopen("/tmp/tshark_version.txt", "r");
        if (version_file) {
            char version_line[256];
            if (fgets(version_line, sizeof(version_line), version_file)) {
                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "TShark found: %s", version_line);
                        fflush(log_file);
                    } else {
                        printf("TShark found: %s", version_line);
                    }
                }
            }
            fclose(version_file);
            unlink("/tmp/tshark_version.txt");
        }
    }
    
    return 1;
}



// Extract all available fields from TShark JSON (recursive) with better formatting
void extract_all_fields_recursive(cJSON* json, const char* prefix, FILE* output) {
    if (!json || !output) return;
    
    if (cJSON_IsString(json) && json->valuestring && strlen(json->valuestring) > 0) {
        // Format field names for better readability
        char formatted_prefix[512];
        format_field_name(prefix, formatted_prefix, sizeof(formatted_prefix));
        fprintf(output, "%-40s: %s\n", formatted_prefix, json->valuestring);
    } else if (cJSON_IsNumber(json)) {
        char formatted_prefix[512];
        format_field_name(prefix, formatted_prefix, sizeof(formatted_prefix));
        fprintf(output, "%-40s: %.6g\n", formatted_prefix, json->valuedouble);
    } else if (cJSON_IsBool(json)) {
        char formatted_prefix[512];
        format_field_name(prefix, formatted_prefix, sizeof(formatted_prefix));
        fprintf(output, "%-40s: %s\n", formatted_prefix, cJSON_IsTrue(json) ? "true" : "false");
    } else if (cJSON_IsArray(json)) {
        int array_size = cJSON_GetArraySize(json);
        for (int i = 0; i < array_size; i++) {
            char new_prefix[512];
            snprintf(new_prefix, sizeof(new_prefix), "%s[%d]", prefix, i);
            extract_all_fields_recursive(cJSON_GetArrayItem(json, i), new_prefix, output);
        }
    } else if (cJSON_IsObject(json)) {
        cJSON* child = json->child;
        while (child) {
            char new_prefix[512];
            if (strlen(prefix) > 0) {
                snprintf(new_prefix, sizeof(new_prefix), "%s.%s", prefix, child->string);
            } else {
                snprintf(new_prefix, sizeof(new_prefix), "%s", child->string);
            }
            extract_all_fields_recursive(child, new_prefix, output);
            child = child->next;
        }
    }
}

// Format field names for better readability
void format_field_name(const char* field_name, char* formatted, size_t max_len) {
    if (!field_name || !formatted) return;
    
    // Replace dots with spaces and capitalize first letters
    int i = 0, j = 0;
    int capitalize_next = 1;
    
    while (field_name[i] && j < (int)max_len - 1) {
        if (field_name[i] == '.') {
            formatted[j++] = ' ';
            formatted[j++] = '>';
            formatted[j++] = ' ';
            capitalize_next = 1;
        } else if (field_name[i] == '_') {
            formatted[j++] = ' ';
            capitalize_next = 1;
        } else {
            if (capitalize_next && field_name[i] >= 'a' && field_name[i] <= 'z') {
                formatted[j++] = field_name[i] - 'a' + 'A';
                capitalize_next = 0;
            } else {
                formatted[j++] = field_name[i];
                capitalize_next = 0;
            }
        }
        i++;
    }
    formatted[j] = '\0';
}

void* direct_analysis_thread(void* arg) {
    direct_analysis_thread_data_t* data = (direct_analysis_thread_data_t*)arg;
    connection_pcap_t* conn = data->connection;

    // Detach to avoid leaking resources
    pthread_detach(pthread_self());

    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Direct analysis thread started for %s (packet %d)\n", 
                   conn->connection_key, data->packet_number);
            fflush(log_file);
        } else {
            printf("Direct analysis thread started for %s (packet %d)\n", 
                   conn->connection_key, data->packet_number);
        }
    }

    // Create temporary PCAP file with just this one packet
    char temp_pcap[256];
    snprintf(temp_pcap, sizeof(temp_pcap), "/tmp/dpiracy_single_%d.pcap", (int)pthread_self());

    pcap_t* temp_handle = pcap_open_dead(DLT_EN10MB, 65535);
    if (temp_handle) {
        pcap_dumper_t* temp_dumper = pcap_dump_open(temp_handle, temp_pcap);
        if (temp_dumper) {
            pcap_dump((u_char*)temp_dumper, &data->packet_header, data->packet_data);
            pcap_dump_close(temp_dumper);

            // Quote paths; analysis_filename is now safe (no '->' or ':')
            char cmd[1024];
            snprintf(cmd, sizeof(cmd),
                "tshark -r '%s' -T json > '%s' 2>/dev/null",
                temp_pcap, conn->analysis_filename);

            int result = system(cmd);

            if (result == 0) {
                conn->analysis_pending = 0;
                conn->analysis_count++;

                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "Direct analysis completed for %s (analysis #%d)\n", 
                               conn->connection_key, conn->analysis_count);
                        fflush(log_file);
                    } else {
                        printf("Direct analysis completed for %s (analysis #%d)\n", 
                               conn->connection_key, conn->analysis_count);
                    }
                }

                // Update dashboard state
                update_dashboard_connection_from_pcap(conn);
            } else {
                // IMPORTANT: clear pending on failure too
                conn->analysis_pending = 0;
                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "Direct analysis failed (exit=%d) for %s\n",
                               result, conn->connection_key);
                        fflush(log_file);
                    } else {
                        printf("Direct analysis failed (exit=%d) for %s\n",
                               result, conn->connection_key);
                    }
                }
            }

            // Clean up temporary file
            unlink(temp_pcap);
        } else {
            // Couldn’t open dumper; clear pending to avoid “stuck analyzing”
            conn->analysis_pending = 0;
        }
        pcap_close(temp_handle);
    } else {
        // Couldn’t open dead pcap; clear pending
        conn->analysis_pending = 0;
    }

    free(data);
    return NULL;
}