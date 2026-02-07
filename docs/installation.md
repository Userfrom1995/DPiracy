# Installation Guide

## Linux Installation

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

### General
- **Go dashboard fails**: Check Go version (1.21+ required)
- **JSON files not found**: Ensure C engine is writing to correct output directory