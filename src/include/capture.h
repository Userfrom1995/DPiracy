#ifndef CAPTURE_H
#define CAPTURE_H

#include "common.h"

// Capture functions
int start_capture(const char* device);
void stop_capture();
pcap_t* init_pcap(const char* device);

#endif