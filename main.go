package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type AgentInfo struct {
	AgentID      string `json:"agent_id"`
	ComputerName string `json:"computer_name"`
	IPAddress    string `json:"ip_address"`
}

type MetricsInfo struct {
	AgentID       string  `json:"agent_id"`
	CPUUsage      float64 `json:"cpu_usage"`
	RAMUsage      float64 `json:"ram_usage"`
	CDriveSpaceGB float64 `json:"c_drive_space_gb"`
}

func getComputerName() (string, error) {
	hostname, err := os.Hostname()
	if err != nil {
		return "", fmt.Errorf("failed to get hostname: %w", err)
	}
	return hostname, nil
}

func getMACAddress() (string, error) {
	// Use getmac command to retrieve MAC address
	cmd := exec.Command("getmac", "/FO", "CSV", "/NH")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to run getmac: %w", err)
	}

	// Parse the first MAC address from the output
	// Format: "MAC-ADDRESS","Transport Name","Network Adapter Name"
	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Remove quotes and split by comma
		parts := strings.Split(line, ",")
		if len(parts) > 0 {
			macAddr := strings.Trim(parts[0], "\"")
			// Check if it's a valid MAC address (not "N/A" or disabled)
			if macAddr != "" && macAddr != "N/A" && !strings.Contains(macAddr, "Disabled") {
				// Normalize MAC address by removing dashes and converting to lowercase
				macAddr = strings.ReplaceAll(macAddr, "-", "")
				macAddr = strings.ToLower(macAddr)
				return macAddr, nil
			}
		}
	}

	return "", fmt.Errorf("no valid MAC address found")
}

func getLocalIP() (string, error) {
	// Run ipconfig to get detailed network information including DNS suffix
	cmd := exec.Command("ipconfig", "/all")
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("failed to run ipconfig: %w", err)
	}

	return parseIPConfigForDNSSuffix(string(output), "digikala.com")
}

func parseIPConfigForDNSSuffix(output, dnsSuffix string) (string, error) {
	lines := strings.Split(output, "\n")

	var currentAdapter strings.Builder
	var foundDNSSuffix bool
	var ipAddress string

	for _, line := range lines {
		line = strings.TrimSpace(line)

		// Check if this is a new adapter section (starts without leading spaces in original)
		if len(line) > 0 && !strings.HasPrefix(strings.TrimLeft(line, " \t"), " ") && strings.Contains(line, "adapter") {
			// If we found a match in the previous adapter, return it
			if foundDNSSuffix && ipAddress != "" {
				return ipAddress, nil
			}
			// Reset for new adapter
			currentAdapter.Reset()
			currentAdapter.WriteString(line)
			foundDNSSuffix = false
			ipAddress = ""
			continue
		}

		// Check for DNS Suffix
		if strings.Contains(line, "Connection-specific DNS Suffix") {
			parts := strings.Split(line, ":")
			if len(parts) >= 2 {
				suffix := strings.TrimSpace(parts[1])
				if suffix == dnsSuffix {
					foundDNSSuffix = true
				}
			}
		}

		// Check for IPv4 Address
		if foundDNSSuffix && strings.Contains(line, "IPv4 Address") {
			// Use regex to extract IP address
			re := regexp.MustCompile(`(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})`)
			matches := re.FindStringSubmatch(line)
			if len(matches) > 0 {
				ipAddress = matches[1]
			}
		}
	}

	// Check one last time after loop ends
	if foundDNSSuffix && ipAddress != "" {
		return ipAddress, nil
	}

	return "", fmt.Errorf("no IP address found with DNS suffix: %s", dnsSuffix)
}

func getOrCreateAgentID() string {
	configFile := "agent_config.json"

	// Get MAC address to generate deterministic agent ID
	macAddr, err := getMACAddress()
	if err != nil {
		log.Printf("Warning: Could not get MAC address: %v, falling back to random UUID", err)
		macAddr = uuid.New().String()
	}

	// Generate deterministic agent ID based on MAC address
	hash := sha256.Sum256([]byte(macAddr))
	hashStr := hex.EncodeToString(hash[:])
	// Take first 32 characters of hash and format as UUID
	agentID := fmt.Sprintf("agent-%s-%s-%s-%s-%s",
		hashStr[0:8],
		hashStr[8:12],
		hashStr[12:16],
		hashStr[16:20],
		hashStr[20:32])

	log.Printf("Generated agent ID based on MAC address: %s", macAddr)

	// Try to load existing agent ID from file
	if data, err := os.ReadFile(configFile); err == nil {
		var config struct {
			AgentID    string `json:"agent_id"`
			MACAddress string `json:"mac_address"`
		}
		if err := json.Unmarshal(data, &config); err == nil && config.AgentID != "" {
			// Check if MAC address matches
			if config.MACAddress == macAddr {
				log.Printf("Using existing agent ID from config file")
				return config.AgentID
			} else {
				log.Printf("MAC address changed, regenerating agent ID")
			}
		}
	}

	// Save to file for future use
	config := struct {
		AgentID    string `json:"agent_id"`
		MACAddress string `json:"mac_address"`
	}{
		AgentID:    agentID,
		MACAddress: macAddr,
	}
	if data, err := json.MarshalIndent(config, "", "  "); err == nil {
		if err := os.WriteFile(configFile, data, 0644); err == nil {
			log.Printf("Saved agent ID to config file")
		}
	}

	return agentID
}

func registerAgent(backendURL string, agentInfo AgentInfo) error {
	jsonData, err := json.Marshal(agentInfo)
	if err != nil {
		return fmt.Errorf("failed to marshal agent info: %w", err)
	}

	resp, err := http.Post(backendURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send registration request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("registration failed with status code: %d", resp.StatusCode)
	}

	return nil
}

func getCPUUsage() (float64, error) {
	// Use PowerShell to get CPU usage
	cmd := exec.Command("powershell", "-Command",
		"(Get-Counter '\\Processor(_Total)\\% Processor Time').CounterSamples[0].CookedValue")
	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("failed to get CPU usage: %w", err)
	}

	line := strings.TrimSpace(string(output))
	cpuUsage, err := strconv.ParseFloat(line, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse CPU usage: %w", err)
	}

	return cpuUsage, nil
}

func getRAMUsage() (float64, error) {
	// Use PowerShell to get RAM usage
	cmd := exec.Command("powershell", "-Command",
		"$os = Get-CimInstance Win32_OperatingSystem; "+
			"$total = $os.TotalVisibleMemorySize; "+
			"$free = $os.FreePhysicalMemory; "+
			"$used = $total - $free; "+
			"($used / $total) * 100")
	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("failed to get RAM info: %w", err)
	}

	line := strings.TrimSpace(string(output))
	ramUsage, err := strconv.ParseFloat(line, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse RAM usage: %w", err)
	}

	return ramUsage, nil
}

func getCDriveFreeSpace() (float64, error) {
	// Use PowerShell to get C drive free space in GB
	cmd := exec.Command("powershell", "-Command",
		"(Get-PSDrive C).Free / 1GB")
	output, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("failed to get C drive space: %w", err)
	}

	line := strings.TrimSpace(string(output))
	freeSpaceGB, err := strconv.ParseFloat(line, 64)
	if err != nil {
		return 0, fmt.Errorf("failed to parse C drive free space: %w", err)
	}

	return freeSpaceGB, nil
}

func collectMetrics(agentID string) (*MetricsInfo, error) {
	cpuUsage, err := getCPUUsage()
	if err != nil {
		return nil, fmt.Errorf("failed to collect CPU usage: %w", err)
	}

	ramUsage, err := getRAMUsage()
	if err != nil {
		return nil, fmt.Errorf("failed to collect RAM usage: %w", err)
	}

	cDriveSpace, err := getCDriveFreeSpace()
	if err != nil {
		return nil, fmt.Errorf("failed to collect C drive space: %w", err)
	}

	return &MetricsInfo{
		AgentID:       agentID,
		CPUUsage:      cpuUsage,
		RAMUsage:      ramUsage,
		CDriveSpaceGB: cDriveSpace,
	}, nil
}

func submitMetrics(backendURL string, metrics MetricsInfo) error {
	jsonData, err := json.Marshal(metrics)
	if err != nil {
		return fmt.Errorf("failed to marshal metrics: %w", err)
	}

	resp, err := http.Post(backendURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		return fmt.Errorf("failed to send metrics: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("metrics submission failed with status code: %d", resp.StatusCode)
	}

	return nil
}

func main() {
	// Get computer information
	computerName, err := getComputerName()
	if err != nil {
		log.Fatalf("Error getting computer name: %v", err)
	}

	ipAddress, err := getLocalIP()
	if err != nil {
		log.Fatalf("Error getting IP address: %v", err)
	}

	agentID := getOrCreateAgentID()

	// Create agent info
	agentInfo := AgentInfo{
		AgentID:      agentID,
		ComputerName: computerName,
		IPAddress:    ipAddress,
	}

	// Log the information
	log.Printf("Agent Information:")
	log.Printf("  Agent ID: %s", agentInfo.AgentID)
	log.Printf("  Computer Name: %s", agentInfo.ComputerName)
	log.Printf("  IP Address: %s", agentInfo.IPAddress)

	// Register with backend
	registerURL := "http://localhost:8080/api/agent/register"
	log.Printf("Registering agent with backend: %s", registerURL)

	err = registerAgent(registerURL, agentInfo)
	if err != nil {
		// Check if it's a 409 conflict (already registered)
		if strings.Contains(err.Error(), "409") {
			log.Println("Agent already registered, continuing with metrics submission...")
		} else {
			log.Fatalf("Failed to register agent: %v", err)
		}
	} else {
		log.Println("Agent registered successfully!")
	}

	// Start metrics submission loop
	metricsURL := "http://localhost:8080/api/agent/metrics"
	log.Println("Starting metrics submission (every 1 hour)...")

	// Submit metrics immediately after registration
	submitMetricsWithLogging(agentID, metricsURL)

	// Create a ticker that fires every hour
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()

	// Run indefinitely, submitting metrics every hour
	for range ticker.C {
		submitMetricsWithLogging(agentID, metricsURL)
	}
}

func submitMetricsWithLogging(agentID, metricsURL string) {
	log.Println("Collecting system metrics...")

	metrics, err := collectMetrics(agentID)
	if err != nil {
		log.Printf("Error collecting metrics: %v", err)
		return
	}

	log.Printf("Metrics collected:")
	log.Printf("  CPU Usage: %.2f%%", metrics.CPUUsage)
	log.Printf("  RAM Usage: %.2f%%", metrics.RAMUsage)
	log.Printf("  C Drive Free Space: %.2f GB", metrics.CDriveSpaceGB)

	err = submitMetrics(metricsURL, *metrics)
	if err != nil {
		log.Printf("Error submitting metrics: %v", err)
		return
	}

	log.Printf("Metrics submitted successfully at %s", time.Now().Format(time.RFC3339))
}
