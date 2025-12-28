#include "../include/output.h"

#ifdef _WIN32
    #include <direct.h>
    #include <io.h>
    #include <sys/stat.h>
    #define mkdir(path, mode) _mkdir(path)
#else
    #include <sys/stat.h>
#endif

void create_output_directory() {
    struct stat st = {0};
    
    // Create main output directory
    if (stat("output", &st) == -1) {
        mkdir("output", 0755);
    }
    
    // No PCAP directory needed - we analyze directly!
    
    // Create analysis subdirectory
    if (stat("output/analysis", &st) == -1) {
        mkdir("output/analysis", 0755);
    }
}

void write_stats_json() {
    cJSON *json = cJSON_CreateObject();
    cJSON *current = cJSON_CreateObject();
    cJSON *protocols = cJSON_CreateObject();
    
    // Current stats
    cJSON_AddNumberToObject(current, "timestamp", (double)time(NULL));
    cJSON_AddNumberToObject(current, "total_packets", (double)stats.total_packets);
    cJSON_AddNumberToObject(current, "total_bytes", (double)stats.total_bytes);
    
    // Protocol breakdown
    cJSON_AddNumberToObject(protocols, "HTTP", (double)stats.http_packets);
    cJSON_AddNumberToObject(protocols, "HTTPS", (double)stats.https_packets);
    cJSON_AddNumberToObject(protocols, "DNS", (double)stats.dns_packets);
    cJSON_AddNumberToObject(protocols, "TCP", (double)stats.tcp_packets);
    cJSON_AddNumberToObject(protocols, "UDP", (double)stats.udp_packets);
    cJSON_AddNumberToObject(protocols, "ICMP", (double)stats.icmp_packets);
    cJSON_AddNumberToObject(protocols, "IPv6", (double)stats.ipv6_packets);
    cJSON_AddNumberToObject(protocols, "ARP", (double)stats.arp_packets);
    cJSON_AddNumberToObject(protocols, "OTHER", (double)stats.other_packets);
    
    cJSON_AddItemToObject(json, "current", current);
    cJSON_AddItemToObject(json, "protocols", protocols);
    
    // Write to file
    char *json_string = cJSON_Print(json);
    FILE *file = fopen("output/stats.json", "w");
    if (file) {
        fprintf(file, "%s", json_string);
        fclose(file);
    }
    
    free(json_string);
    cJSON_Delete(json);
}

void write_connections_json() {
    cJSON *json = cJSON_CreateObject();
    cJSON *connections_array = cJSON_CreateArray();
    
    // Thread-safe access to connections
    pthread_mutex_lock(&connections_mutex);
    
    for (int i = 0; i < connection_count && i < 50; i++) {
        cJSON *conn = cJSON_CreateObject();
        cJSON_AddStringToObject(conn, "src_ip", top_connections[i].src_ip);
        cJSON_AddStringToObject(conn, "dst_ip", top_connections[i].dst_ip);
        cJSON_AddStringToObject(conn, "dst_domain", top_connections[i].dst_domain);
        cJSON_AddNumberToObject(conn, "src_port", top_connections[i].src_port);
        cJSON_AddNumberToObject(conn, "dst_port", top_connections[i].dst_port);
        cJSON_AddStringToObject(conn, "protocol", top_connections[i].protocol);
        cJSON_AddNumberToObject(conn, "packet_count", top_connections[i].packet_count);
        cJSON_AddNumberToObject(conn, "bytes", (double)top_connections[i].bytes);
        cJSON_AddNumberToObject(conn, "last_seen", (double)top_connections[i].last_seen);
        cJSON_AddBoolToObject(conn, "is_active", top_connections[i].is_active);
        
        // Enhanced analysis data - add directly to connection object (not nested)
        // Application layer
        cJSON_AddStringToObject(conn, "application", top_connections[i].enhanced.application);
        cJSON_AddStringToObject(conn, "detailed_protocol", top_connections[i].enhanced.detailed_protocol);
        cJSON_AddStringToObject(conn, "server_name", top_connections[i].enhanced.server_name);
        cJSON_AddStringToObject(conn, "certificate_info", top_connections[i].enhanced.certificate_info);
        cJSON_AddStringToObject(conn, "user_agent", top_connections[i].enhanced.user_agent);
        cJSON_AddStringToObject(conn, "http_host", top_connections[i].enhanced.http_host);
        cJSON_AddStringToObject(conn, "http_method", top_connections[i].enhanced.http_method);
        cJSON_AddStringToObject(conn, "http_uri", top_connections[i].enhanced.http_uri);
        cJSON_AddStringToObject(conn, "http_response_code", top_connections[i].enhanced.http_response_code);
        
        // Transport layer
        cJSON_AddNumberToObject(conn, "tcp_window_size", top_connections[i].enhanced.tcp_window_size);
        cJSON_AddNumberToObject(conn, "tcp_mss", top_connections[i].enhanced.tcp_mss);
        cJSON_AddStringToObject(conn, "tcp_flags", top_connections[i].enhanced.tcp_flags);
        cJSON_AddNumberToObject(conn, "tcp_seq_num", top_connections[i].enhanced.tcp_seq_num);
        cJSON_AddNumberToObject(conn, "tcp_ack_num", top_connections[i].enhanced.tcp_ack_num);
        cJSON_AddNumberToObject(conn, "tcp_retransmissions", top_connections[i].enhanced.tcp_retransmissions);
        cJSON_AddNumberToObject(conn, "rtt_ms", top_connections[i].enhanced.rtt_ms);
        
        // Network layer
        cJSON_AddNumberToObject(conn, "ip_ttl", top_connections[i].enhanced.ip_ttl);
        cJSON_AddNumberToObject(conn, "ip_tos", top_connections[i].enhanced.ip_tos);
        cJSON_AddStringToObject(conn, "ip_flags", top_connections[i].enhanced.ip_flags);
        cJSON_AddNumberToObject(conn, "fragment_offset", top_connections[i].enhanced.fragment_offset);
        cJSON_AddNumberToObject(conn, "packet_size_min", top_connections[i].enhanced.packet_size_min);
        cJSON_AddNumberToObject(conn, "packet_size_max", top_connections[i].enhanced.packet_size_max);
        cJSON_AddNumberToObject(conn, "packet_size_avg", top_connections[i].enhanced.packet_size_avg);
        
        // Data link layer
        cJSON_AddStringToObject(conn, "src_mac", top_connections[i].enhanced.src_mac);
        cJSON_AddStringToObject(conn, "dst_mac", top_connections[i].enhanced.dst_mac);
        cJSON_AddNumberToObject(conn, "vlan_id", top_connections[i].enhanced.vlan_id);
        
        // Timing analysis
        cJSON_AddNumberToObject(conn, "first_seen", (double)top_connections[i].enhanced.first_seen);
        cJSON_AddNumberToObject(conn, "duration_seconds", top_connections[i].enhanced.duration_seconds);
        cJSON_AddNumberToObject(conn, "packets_per_second", top_connections[i].enhanced.packets_per_second);
        cJSON_AddNumberToObject(conn, "bytes_per_second", top_connections[i].enhanced.bytes_per_second);
        
        // Geographic info
        cJSON_AddStringToObject(conn, "src_country", top_connections[i].enhanced.src_country);
        cJSON_AddStringToObject(conn, "dst_country", top_connections[i].enhanced.dst_country);
        cJSON_AddStringToObject(conn, "src_asn", top_connections[i].enhanced.src_asn);
        cJSON_AddStringToObject(conn, "dst_asn", top_connections[i].enhanced.dst_asn);
        cJSON_AddStringToObject(conn, "src_organization", top_connections[i].enhanced.src_organization);
        cJSON_AddStringToObject(conn, "dst_organization", top_connections[i].enhanced.dst_organization);
        
        // Port information for network analysis
        cJSON_AddNumberToObject(conn, "device_port", top_connections[i].src_port);
        cJSON_AddNumberToObject(conn, "server_port", top_connections[i].dst_port);
        
        // Protocol-specific data
        cJSON_AddStringToObject(conn, "dns_queries", top_connections[i].enhanced.dns_queries);
        cJSON_AddStringToObject(conn, "tls_version", top_connections[i].enhanced.tls_version);
        cJSON_AddStringToObject(conn, "tls_cipher", top_connections[i].enhanced.tls_cipher);
        cJSON_AddStringToObject(conn, "tls_sni", top_connections[i].enhanced.tls_sni);
        cJSON_AddNumberToObject(conn, "ssh_version", top_connections[i].enhanced.ssh_version);
        cJSON_AddStringToObject(conn, "ftp_commands", top_connections[i].enhanced.ftp_commands);
        
        // Quality of service
        cJSON_AddNumberToObject(conn, "jitter_ms", top_connections[i].enhanced.jitter_ms);
        cJSON_AddNumberToObject(conn, "packet_loss_percent", top_connections[i].enhanced.packet_loss_percent);
        cJSON_AddNumberToObject(conn, "out_of_order_packets", top_connections[i].enhanced.out_of_order_packets);
        cJSON_AddNumberToObject(conn, "duplicate_packets", top_connections[i].enhanced.duplicate_packets);
        
        cJSON_AddNumberToObject(conn, "analysis_count", top_connections[i].analysis_count);
        
        cJSON_AddItemToArray(connections_array, conn);
    }
    
    pthread_mutex_unlock(&connections_mutex);
    
    cJSON_AddItemToObject(json, "top_connections", connections_array);
    
    // Write to file
    char *json_string = cJSON_Print(json);
    FILE *file = fopen("output/connections.json", "w");
    if (file) {
        fprintf(file, "%s", json_string);
        fclose(file);
    }
    
    free(json_string);
    cJSON_Delete(json);
}