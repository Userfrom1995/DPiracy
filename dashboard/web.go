package main

import (
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/mux"
	"github.com/gorilla/websocket"
    "path/filepath"
)

type WebDashboard struct {
	port          int
	dataLoader    *DataLoader
	upgrader      websocket.Upgrader
	clients       map[*websocket.Conn]bool
	analysisCache map[string]interface{}
	cacheMutex    sync.RWMutex
}

func NewWebDashboard(port int, outputDir string) *WebDashboard {
	return &WebDashboard{
		port:          port,
		dataLoader:    NewDataLoader(outputDir),
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool {
				return true // Allow all origins for development
			},
		},
		clients:       make(map[*websocket.Conn]bool),
		analysisCache: make(map[string]interface{}),
	}
}

func (wd *WebDashboard) Start() error {
	r := mux.NewRouter()

	// API routes
	r.HandleFunc("/api/stats", wd.handleStats).Methods("GET")
	r.HandleFunc("/api/connections", wd.handleConnections).Methods("GET")
	r.HandleFunc("/ws", wd.handleWebSocket)

	// Connection details routes
	r.HandleFunc("/connection/{id}", wd.handleConnectionDetails).Methods("GET")
	r.HandleFunc("/api/connection/{id}/details", wd.handleConnectionDetailsAPI).Methods("GET")

	// Serve static files
	r.PathPrefix("/static/").Handler(http.StripPrefix("/static/", http.FileServer(http.Dir("./static/"))))

	// Serve main dashboard
	r.HandleFunc("/", wd.handleIndex).Methods("GET")

	// Start WebSocket broadcaster
	go wd.broadcastUpdates()

	fmt.Printf("🌐 Web dashboard running on http://localhost:%d\n", wd.port)
	return http.ListenAndServe(":"+strconv.Itoa(wd.port), r)
}

func (wd *WebDashboard) handleStats(w http.ResponseWriter, r *http.Request) {
	data, err := wd.dataLoader.LoadData()
	if err != nil {
		http.Error(w, "Failed to load data", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data.Stats)
}

func (wd *WebDashboard) handleConnections(w http.ResponseWriter, r *http.Request) {
	data, err := wd.dataLoader.LoadData()
	if err != nil {
		http.Error(w, "Failed to load data", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data.Connections)
}

func (wd *WebDashboard) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := wd.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	wd.clients[conn] = true
	defer delete(wd.clients, conn)

	// Send initial data
	data, _ := wd.dataLoader.LoadData()
	conn.WriteJSON(map[string]interface{}{
		"type": "initial_data",
		"data": data,
	})

	// Keep connection alive
	for {
		_, _, err := conn.ReadMessage()
		if err != nil {
			break
		}
	}
}

func (wd *WebDashboard) handleIndex(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "./static/index.html")
}

func (wd *WebDashboard) handleConnectionDetails(w http.ResponseWriter, r *http.Request) {
	http.ServeFile(w, r, "./static/connection-details.html")
}

func (wd *WebDashboard) handleConnectionDetailsAPI(w http.ResponseWriter, r *http.Request) {
    vars := mux.Vars(r)
    connectionId := vars["id"]
    
    // Load connection data
    data, err := wd.dataLoader.LoadData()
    if err != nil {
        http.Error(w, "Failed to load data", http.StatusInternalServerError)
        return
    }
    
    // Find the specific connection
    for _, conn := range data.Connections.TopConnections {
        connId := fmt.Sprintf("%s:%d", conn.DstIP, conn.DstPort)
        if connId == connectionId {
            // Build the same key that C uses: src_ip_srcPort_dst_ip_dstPort (dots replaced with underscores)
            connectionKey := fmt.Sprintf("%s_%d_%s_%d", 
                strings.ReplaceAll(conn.SrcIP, ".", "_"), conn.SrcPort,
                strings.ReplaceAll(conn.DstIP, ".", "_"), conn.DstPort)

            // Determine analysis dir from configured output directory
            analysisDir := filepath.Join(filepath.Dir(wd.dataLoader.connectionsPath), "analysis")
            rawAnalysisFile := filepath.Join(analysisDir, connectionKey + ".json")

            response := map[string]interface{}{
                "connection":       conn,
                "complete_analysis": "",
                "has_analysis":     conn.AnalysisCount > 0,
            }
            
            // Check cache first
            wd.cacheMutex.RLock()
            cachedAnalysis, hasCache := wd.analysisCache[connectionKey]
            wd.cacheMutex.RUnlock()
            
            // Read raw TShark JSON analysis
            if rawData, err := ioutil.ReadFile(rawAnalysisFile); err == nil {
                var jsonData interface{}
                if json.Unmarshal(rawData, &jsonData) == nil {
                    // Update cache with new analysis
                    wd.cacheMutex.Lock()
                    wd.analysisCache[connectionKey] = jsonData
                    wd.cacheMutex.Unlock()
                    response["raw_analysis"] = jsonData
                } else {
                    // File exists but contains invalid JSON
                    response["analysis_error"] = "Analysis file exists but contains invalid data"
                    if hasCache {
                        response["raw_analysis"] = cachedAnalysis
                    }
                }
            } else {
                // File doesn't exist
                if conn.AnalysisCount > 0 {
                    response["analysis_error"] = "Analysis completed but data file is missing"
                }
                if hasCache {
                    response["raw_analysis"] = cachedAnalysis
                }
            }
            
            w.Header().Set("Content-Type", "application/json")
            json.NewEncoder(w).Encode(response)
            return
        }
    }
    
    // Connection not found
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(map[string]string{"error": "Connection not found"})
}

func (wd *WebDashboard) broadcastUpdates() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		if len(wd.clients) == 0 {
			continue
		}

		if wd.dataLoader.HasDataChanged() {
			data, err := wd.dataLoader.LoadData()
			if err != nil {
				continue
			}

			message := map[string]interface{}{
				"type": "update",
				"data": data,
			}

			for client := range wd.clients {
				err := client.WriteJSON(message)
				if err != nil {
					client.Close()
					delete(wd.clients, client)
				}
			}
		}
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return !os.IsNotExist(err)
}