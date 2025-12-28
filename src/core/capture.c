#include "../include/capture.h"
#include "../include/parser.h"
#include "../include/output.h"

extern int running;

pcap_t* init_pcap(const char* device) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t* handle;

    // Open the device for capturing
    handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) {
        printf("Error opening device %s: %s\n", device, errbuf);
        return NULL;
    }

    return handle;
}

void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    (void)args; // Suppress unused parameter warning
    
    // Update basic stats
    stats.total_packets++;
    stats.total_bytes += header->len;
    stats.last_update = time(NULL);

    // Extract connection info from packet
    struct ether_header *eth_header = (struct ether_header *)packet;
    if (ntohs(eth_header->ether_type) == ETHERTYPE_IP) {
        struct ip *ip_header = (struct ip *)(packet + sizeof(struct ether_header));
        char src_ip[16], dst_ip[16];
        strcpy(src_ip, inet_ntoa(ip_header->ip_src));
        strcpy(dst_ip, inet_ntoa(ip_header->ip_dst));
        
        int src_port = 0, dst_port = 0;
        char protocol[16] = "IP";
        
        // Extract port info and determine protocol
        if (ip_header->ip_p == IPPROTO_TCP) {
            struct tcphdr *tcp_header = (struct tcphdr *)(packet + sizeof(struct ether_header) + (ip_header->ip_hl * 4));
            src_port = ntohs(tcp_header->th_sport);
            dst_port = ntohs(tcp_header->th_dport);
            
            if (dst_port == 80 || src_port == 80) strcpy(protocol, "HTTP");
            else if (dst_port == 443 || src_port == 443) strcpy(protocol, "HTTPS");
            else if (dst_port == 22 || src_port == 22) strcpy(protocol, "SSH");
            else if (dst_port == 21 || src_port == 21) strcpy(protocol, "FTP");
            else strcpy(protocol, "TCP");
            
            stats.tcp_packets++;
        } else if (ip_header->ip_p == IPPROTO_UDP) {
            struct udphdr *udp_header = (struct udphdr *)(packet + sizeof(struct ether_header) + (ip_header->ip_hl * 4));
            src_port = ntohs(udp_header->uh_sport);
            dst_port = ntohs(udp_header->uh_dport);
            
            if (dst_port == 53 || src_port == 53) strcpy(protocol, "DNS");
            else if (dst_port == 443 || src_port == 443) strcpy(protocol, "QUIC");
            else strcpy(protocol, "UDP");
            
            stats.udp_packets++;
        } else if (ip_header->ip_p == IPPROTO_ICMP) {
            strcpy(protocol, "ICMP");
            stats.icmp_packets++;
        }
        
        // Update protocol-specific stats
        if (strcmp(protocol, "HTTP") == 0) stats.http_packets++;
        else if (strcmp(protocol, "HTTPS") == 0) stats.https_packets++;
        else if (strcmp(protocol, "DNS") == 0) stats.dns_packets++;
        
        // Get or create PCAP connection
        connection_pcap_t* pcap_conn = get_or_create_pcap_connection(src_ip, dst_ip, src_port, dst_port, protocol);
        
        if (pcap_conn) {
            // Store packet in memory buffer for analysis (no PCAP files!)
            if (pcap_conn->packet_count < 1000) { // Keep last 1000 packets in memory
                int buffer_index = pcap_conn->packet_count % 1000;
                memcpy(pcap_conn->packet_buffer[buffer_index].data, packet, header->len);
                pcap_conn->packet_buffer[buffer_index].length = header->len;
                pcap_conn->packet_buffer[buffer_index].timestamp = time(NULL);
                memcpy(&pcap_conn->packet_buffer[buffer_index].header, header, sizeof(struct pcap_pkthdr));
            }
            
            pcap_conn->packet_count++;
            pcap_conn->bytes += header->len;
            pcap_conn->last_seen = time(NULL);
            pcap_conn->is_active = 1;
            
            // Trigger direct packet analysis at exactly 100, 200, 300, etc. packets
            if (pcap_conn->packet_count % ANALYSIS_PACKET_INTERVAL == 0 && !pcap_conn->analysis_pending) {
                if (!silent_mode) {
                    if (log_file) {
                        fprintf(log_file, "Triggering direct analysis for connection %s at packet %d\n", 
                               pcap_conn->connection_key, pcap_conn->packet_count);
                        fflush(log_file);
                    } else {
                        printf("Triggering direct analysis for connection %s at packet %d\n", 
                               pcap_conn->connection_key, pcap_conn->packet_count);
                    }
                }
                
                // Analyze the current packet directly (no PCAP file needed!)
                queue_direct_packet_analysis(pcap_conn, packet, header);
                pcap_conn->analysis_pending = 1;
            }
        }
        
        // Update legacy connection tracking for dashboard compatibility
        update_connection_stats(src_ip, dst_ip, src_port, dst_port, protocol, header->len);
    } else if (ntohs(eth_header->ether_type) == ETHERTYPE_IPV6) {
        stats.ipv6_packets++;
    } else if (ntohs(eth_header->ether_type) == ETHERTYPE_ARP) {
        stats.arp_packets++;
    } else {
        stats.other_packets++;
    }

    // Write stats and connections JSON every 50 packets (for faster dashboard updates)
    if (stats.total_packets % 50 == 0) {
        write_stats_json();
        write_connections_json();
        
        // Only show progress if not in silent mode
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Captured %lu packets, %lu bytes | PCAP connections: %d | Dashboard connections: %d\n", 
                       stats.total_packets, stats.total_bytes, total_pcap_connections, connection_count);
                fflush(log_file);
            } else {
                printf("Captured %lu packets, %lu bytes | PCAP connections: %d | Dashboard connections: %d\n", 
                       stats.total_packets, stats.total_bytes, total_pcap_connections, connection_count);
            }
        }
    }
}

int start_capture(const char* device) {
    pcap_t* handle;
    
    handle = init_pcap(device);
    if (handle == NULL) {
        return -1;
    }

    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Starting packet capture on %s...\n", device);
            fflush(log_file);
        } else {
            printf("Starting packet capture on %s...\n", device);
        }
    }

    // Start the capture loop
    while (running) {
        int result = pcap_dispatch(handle, 10, packet_handler, NULL);
        if (result == -1) {
            printf("Error in pcap_dispatch: %s\n", pcap_geterr(handle));
            break;
        }
        
        // Small delay to prevent overwhelming the system
        usleep(1000); // 1ms
    }

    // Cleanup
    pcap_close(handle);
    
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "Packet capture stopped.\n");
            fflush(log_file);
        } else {
            printf("Packet capture stopped.\n");
        }
    }
    
    // Write final stats
    write_stats_json();
    write_connections_json();
    
    return 0;
}