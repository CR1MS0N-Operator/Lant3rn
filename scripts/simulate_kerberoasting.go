package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

type alert struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Severity string `json:"severity"`
	Time     string `json:"time"`
	User     string `json:"user"`
	Host     string `json:"host"`
	Details  string `json:"details"`
}

type alertCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

type alertsData struct {
	Window string      `json:"window"`
	Recent []alert     `json:"recent"`
	Counts alertCounts `json:"counts"`
}

type alertsFile struct {
	Summary string     `json:"summary"`
	Data    alertsData `json:"data"`
}

type statusData struct {
	Mode            string `json:"mode"`
	FixturesVersion string `json:"fixtures_version"`
	AlertsTotal     int    `json:"alerts_total"`
	IncidentsOpen   int    `json:"incidents_open"`
	Detectors       int    `json:"detectors"`
	LastRefresh     string `json:"last_refresh"`
}

type statusFile struct {
	Summary string     `json:"summary"`
	Data    statusData `json:"data"`
}

var simulatedAlert = alert{
	ID:       "AL-1004",
	Type:     "Kerberoasting",
	Severity: "critical",
	Time:     "2026-02-01T09:05:00Z",
	User:     "svc_web",
	Host:     "WS-19",
	Details:  "Kerberoasting simulation triggered by script.",
}

func loadJSON(path string, target any) error {
	contents, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(contents, target)
}

func saveJSON(path string, value any) error {
	contents, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	contents = append(contents, '\n')
	return os.WriteFile(path, contents, 0o644)
}

func fixtureFileExists(dir string) bool {
	for _, name := range []string{"alerts.json", "status.json"} {
		info, err := os.Stat(filepath.Join(dir, "data", "mock", name))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func repoRoot() (string, error) {
	cwd, err := os.Getwd()
	if err == nil {
		for dir := cwd; ; dir = filepath.Dir(dir) {
			if fixtureFileExists(dir) {
				return dir, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
		}
	}

	_, source, _, ok := runtime.Caller(0)
	if ok {
		root := filepath.Dir(filepath.Dir(source))
		if fixtureFileExists(root) {
			return root, nil
		}
	}

	return "", fmt.Errorf("could not locate data/mock fixtures")
}

func updateAlerts(mockDir string) (int, error) {
	path := filepath.Join(mockDir, "alerts.json")
	var alerts alertsFile
	if err := loadJSON(path, &alerts); err != nil {
		return 0, err
	}

	recent := make([]alert, 0, len(alerts.Data.Recent)+1)
	recent = append(recent, simulatedAlert)
	for _, existing := range alerts.Data.Recent {
		if existing.ID != simulatedAlert.ID {
			recent = append(recent, existing)
		}
	}
	alerts.Data.Recent = recent

	counts := alertCounts{}
	for _, existing := range recent {
		switch existing.Severity {
		case "critical":
			counts.Critical++
		case "high":
			counts.High++
		case "medium":
			counts.Medium++
		case "low":
			counts.Low++
		}
	}
	alerts.Data.Counts = counts

	total := len(recent)
	alerts.Summary = fmt.Sprintf("%d recent alerts in last 24h. %d critical, %d high, %d medium.", total, counts.Critical, counts.High, counts.Medium)

	return total, saveJSON(path, alerts)
}

func updateStatus(mockDir string, alertTotal int) error {
	path := filepath.Join(mockDir, "status.json")
	var status statusFile
	if err := loadJSON(path, &status); err != nil {
		return err
	}

	status.Data.AlertsTotal = alertTotal
	status.Data.LastRefresh = "2026-02-01T09:10:00Z"
	status.Data.FixturesVersion = "2026-02-01-sim"
	status.Summary = fmt.Sprintf("Mock status OK. %d alerts, %d incidents, %d detectors.", alertTotal, status.Data.IncidentsOpen, status.Data.Detectors)

	return saveJSON(path, status)
}

func run() error {
	root, err := repoRoot()
	if err != nil {
		return err
	}
	mockDir := filepath.Join(root, "data", "mock")

	total, err := updateAlerts(mockDir)
	if err != nil {
		return err
	}
	if err := updateStatus(mockDir, total); err != nil {
		return err
	}
	fmt.Println("Simulation applied to mock fixtures.")
	return nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "simulate_kerberoasting: %v\n", err)
		os.Exit(1)
	}
}
