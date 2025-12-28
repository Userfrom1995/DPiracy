# Installation Guide

## Linux Installation (Primary Support)

### Prerequisites
```bash
# Ubuntu/Debian
sudo apt-get update
sudo apt-get install libpcap-dev libcjson-dev build-essential cmake tshark golang-go
```

### Build Process
```bash
# 1. Clone repository
git clone https://github.com/DeepBreach/DPiracy.git
cd DPiracy

# 2. Build C engine
mkdir build && cd build
cmake ..
make
cd ..

# 3. Setup Go dashboard
cd dashboard
go mod tidy
cd ..
```

### Verification
```bash
# Test C engine
cd build
sudo ./dpiracy -h

# Test Go dashboard
cd ../dashboard
go run . -mode terminal
```

## Windows Installation (Experimental Support)

### Prerequisites
1. Install MSYS2: https://www.msys2.org/
2. Install Npcap: https://npcap.com/
3. Open MSYS2 MinGW 64-bit terminal

### Dependencies
```bash
# In MSYS2 MinGW 64-bit terminal
pacman -S mingw-w64-x86_64-gcc
pacman -S mingw-w64-x86_64-cmake
pacman -S mingw-w64-x86_64-libpcap
pacman -S mingw-w64-x86_64-cjson
pacman -S mingw-w64-x86_64-go
pacman -S mingw-w64-x86_64-getopt
```

### Build Process
```bash
# Same as Linux
mkdir build && cd build
cmake ..
ninja  # or make
cd ..

cd dashboard
go mod tidy
```

### Known Issues
- Requires Npcap installation
- May need Administrator privileges
- Interface names differ from Linux (e.g., "Wi-Fi", "Ethernet")

## macOS Installation (Untested)

Should work similar to Linux with Homebrew:
```bash
brew install libpcap cjson cmake go
# Then follow Linux build process
```

## Troubleshooting

### Linux
- **Permission denied**: Run with `sudo`
- **libpcap not found**: Install `libpcap-dev`
- **Build fails**: Check CMake version (3.10+ required)

### Windows
- **pcap.h not found**: Install MinGW64 version of libpcap
- **Interface not found**: Install Npcap, run as Administrator
- **Build fails**: Ensure using MinGW64 terminal, not MSYS2 terminal

### General
- **Go dashboard fails**: Check Go version (1.21+ required)
- **JSON files not found**: Ensure C engine is writing to correct output directory