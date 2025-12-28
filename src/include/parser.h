#ifndef PARSER_H
#define PARSER_H

#include "common.h"

// Protocol parsing functions
void parse_ethernet(const u_char *packet);
void parse_ip(const u_char *packet, int offset);
void parse_tcp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip);
void parse_udp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip);
void parse_icmp(const u_char *packet, int offset, const char* src_ip, const char* dst_ip);
void parse_ipv6(const u_char *packet, int offset);
void parse_arp(const u_char *packet, int offset);
void update_connection_stats(const char* src_ip, const char* dst_ip, int src_port, int dst_port, const char* protocol, int bytes);
void parse_http_headers(const u_char *payload, int payload_len, enhanced_info_t *enhanced);
void analyze_tcp_details(const u_char *packet, int tcp_offset, enhanced_info_t *enhanced);
void parse_tls_handshake(const u_char *payload, int payload_len, enhanced_info_t *enhanced);
void parse_client_hello(const u_char *handshake, int len, enhanced_info_t *enhanced);
void parse_sni_extension(const u_char *sni_data, int sni_len, enhanced_info_t *enhanced);
void parse_dns_query(const u_char *payload, int payload_len, enhanced_info_t *enhanced);
#endif