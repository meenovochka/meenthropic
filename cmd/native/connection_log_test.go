package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func readConnectionEvents(t *testing.T, path string) []connectionEvent {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	var events []connectionEvent
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var event connectionEvent
		if err := json.Unmarshal(scanner.Bytes(), &event); err != nil {
			t.Fatal(err)
		}
		events = append(events, event)
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	return events
}

func TestConnectionLogRecordsRejectedAttemptsWithoutRequestData(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(path, connectionLogLimit)
	if err != nil {
		t.Fatal(err)
	}
	defer log.close()
	r := runtime{log: log}
	request := httptest.NewRequest(http.MethodConnect, "claude.ai:443", strings.NewReader("private-body"))
	request.Header.Set("Proxy-Authorization", "private-authorization")
	r.proxy(httptest.NewRecorder(), request)
	request = httptest.NewRequest(http.MethodConnect, "ignored.example:443", nil)
	request.RequestURI = "private-user@claude.ai:443"
	r.proxy(httptest.NewRecorder(), request)
	events := readConnectionEvents(t, path)
	if len(events) != 2 || events[0].Target != "claude.ai:443" || events[0].Result != "locked" ||
		events[0].Status != http.StatusServiceUnavailable || events[1].Target != "" ||
		events[0].Connection == events[1].Connection || events[0].Time.IsZero() {
		t.Fatalf("unexpected connection event metadata: %+v", events)
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(content), "private-") {
		t.Fatal("proxy request data was written to the journal")
	}
}

func TestConnectionLogRotatesAndDoesNotReopenAfterClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "connections.jsonl")
	log, err := openConnectionLog(path, 150)
	if err != nil {
		t.Fatal(err)
	}
	for i := uint64(1); i <= 5; i++ {
		log.write(connectionEvent{Event: "connect", Connection: i, Target: "claude.ai:443", Result: "established"})
	}
	log.close()
	log.write(connectionEvent{Event: "must-not-reopen"})
	for index, suffix := range []string{"", ".1", ".2"} {
		events := readConnectionEvents(t, path+suffix)
		if len(events) != 1 || events[0].Connection != uint64(5-index) {
			t.Fatal("journal rotation did not retain the most recent three generations")
		}
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatal("unexpected old log generation")
	}
}
