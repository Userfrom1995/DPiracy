package main

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"os"
	"time"
)

type DataLoader struct {
	statsPath       string
	connectionsPath string
	lastStatsModTime time.Time
	lastConnModTime  time.Time
}

func NewDataLoader(outputDir string) *DataLoader {
	return &DataLoader{
		statsPath:       outputDir + "/stats.json",
		connectionsPath: outputDir + "/connections.json",
	}
}

func (dl *DataLoader) LoadData() (*DashboardData, error) {
	data := &DashboardData{
		LastUpdate: time.Now(),
		IsActive:   false,
	}

	// Load stats
	if err := dl.loadStats(&data.Stats); err != nil {
		// If no stats file, use empty stats
		data.Stats = Stats{}
	} else {
		data.IsActive = true
	}

	// Load connections
	if err := dl.loadConnections(&data.Connections); err != nil {
		// If no connections file, use empty connections
		data.Connections = ConnectionsData{TopConnections: []Connection{}}
	}

	return data, nil
}

func (dl *DataLoader) loadStats(stats *Stats) error {
	if !dl.fileExists(dl.statsPath) {
		return fmt.Errorf("stats file not found")
	}

	data, err := ioutil.ReadFile(dl.statsPath)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, stats)
}

func (dl *DataLoader) loadConnections(connections *ConnectionsData) error {
	if !dl.fileExists(dl.connectionsPath) {
		return fmt.Errorf("connections file not found")
	}

	data, err := ioutil.ReadFile(dl.connectionsPath)
	if err != nil {
		return err
	}

	return json.Unmarshal(data, connections)
}

func (dl *DataLoader) fileExists(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}

func (dl *DataLoader) HasDataChanged() bool {
	statsChanged := dl.hasFileChanged(dl.statsPath, &dl.lastStatsModTime)
	connChanged := dl.hasFileChanged(dl.connectionsPath, &dl.lastConnModTime)
	return statsChanged || connChanged
}

func (dl *DataLoader) hasFileChanged(path string, lastModTime *time.Time) bool {
	if !dl.fileExists(path) {
		return false
	}

	info, err := os.Stat(path)
	if err != nil {
		return false
	}

	if info.ModTime().After(*lastModTime) {
		*lastModTime = info.ModTime()
		return true
	}

	return false
}

func formatBytes(bytes int64) string {
	const unit = 1024
	if bytes < unit {
		return fmt.Sprintf("%d B", bytes)
	}
	div, exp := int64(unit), 0
	for n := bytes / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(bytes)/float64(div), "KMGTPE"[exp])
}

func formatNumber(num int64) string {
	if num < 1000 {
		return fmt.Sprintf("%d", num)
	}
	if num < 1000000 {
		return fmt.Sprintf("%.1fK", float64(num)/1000)
	}
	return fmt.Sprintf("%.1fM", float64(num)/1000000)
}