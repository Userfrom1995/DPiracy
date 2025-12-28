#include "include/common.h"
#include "include/capture.h"
#include "include/output.h"
#include <signal.h>

// Global variables
packet_stats_t stats;
connection_info_t top_connections[50];
int connection_count = 0;
int running = 1;

// PCAP connection management
connection_pcap_t* connection_pcap_table[1024];
int total_pcap_connections = 0;

// Threading globals
packet_queue_t analysis_queue;
pthread_t analysis_thread;
pthread_mutex_t connections_mutex;
pthread_mutex_t pcap_connections_mutex;
volatile int analysis_running = 0;

// Logging globals
int silent_mode = 0;
FILE* log_file = NULL;

void signal_handler(int sig) {
    (void)sig; // Suppress unused parameter warning
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "\nShutting down DPiracy...\n");
            fflush(log_file);
        } else {
            printf("\nShutting down DPiracy...\n");
        }
    }
    running = 0;
}

void print_usage(const char* program_name) {
    printf("Usage: %s -i <device> [-o <output_dir>] [-s] [-l <logfile>]\n", program_name);
    printf("  -i <device>     Network device to capture (e.g., eth0, wlan0, Ethernet)\n");
    printf("  -o <output_dir> Output directory for JSON files (default: ./output)\n");
    printf("  -s              Silent mode - no console output\n");
    printf("  -l <logfile>    Log output to file instead of console\n");
    printf("  -h              Show this help message\n");
}

int main(int argc, char *argv[]) {
    char *device = NULL;
    char *output_dir = "./output";
    char *log_filename = NULL;
    int opt;

    // Parse command line arguments
    while ((opt = getopt(argc, argv, "i:o:sl:h")) != -1) {
        switch (opt) {
            case 'i':
                device = optarg;
                break;
            case 'o':
                output_dir = optarg;
                break;
            case 's':
                silent_mode = 1;
                break;
            case 'l':
                log_filename = optarg;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (device == NULL) {
        printf("Error: Network interface is required\n");
        print_usage(argv[0]);
        return 1;
    }

    // Setup log file if specified
    if (log_filename) {
        log_file = fopen(log_filename, "w");
        if (!log_file) {
            printf("Error: Cannot open log file %s\n", log_filename);
            return 1;
        }
    }

    // Setup signal handler
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    // Initialize - only show if not silent
    if (!silent_mode) {
        if (log_file) {
            fprintf(log_file, "🏴‍☠️ DPiracy - Deep Packet Inspection Tool\n");
            fprintf(log_file, "Monitoring interface: %s\n", device);
            fprintf(log_file, "Output directory: %s\n", output_dir);
            fprintf(log_file, "Log file: %s\n", log_filename);
            fprintf(log_file, "Press Ctrl+C to stop...\n\n");
            fflush(log_file);
        } else {
            printf("🏴‍☠️ DPiracy - Deep Packet Inspection Tool\n");
            printf("Monitoring interface: %s\n", device);
            printf("Output directory: %s\n", output_dir);
            printf("Press Ctrl+C to stop...\n\n");
        }
    }

    init_stats();
    create_output_directory();
    init_pcap_connection_system();
    
    // Test TShark availability
    if (!test_tshark_availability()) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Warning: TShark not available. Enhanced analysis will be limited.\n");
                fflush(log_file);
            } else {
                printf("Warning: TShark not available. Enhanced analysis will be limited.\n");
            }
        }
    }

    // Initialize analysis system
    if (init_analysis_system() != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to initialize analysis system\n");
                fflush(log_file);
            } else {
                printf("Failed to initialize analysis system\n");
            }
        }
        if (log_file) fclose(log_file);
        return 1;
    }

    // Start packet capture
    if (start_capture(device) != 0) {
        if (!silent_mode) {
            if (log_file) {
                fprintf(log_file, "Failed to start packet capture\n");
                fflush(log_file);
            } else {
                printf("Failed to start packet capture\n");
            }
        }
        cleanup_analysis_system();
        if (log_file) fclose(log_file);
        return 1;
    }

    // Cleanup
    cleanup_analysis_system();
    cleanup_pcap_connection_system();
    if (log_file) {
        fclose(log_file);
    }
    return 0;
}