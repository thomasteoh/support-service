package llmesh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// fakeLLM is a tiny HTTP server that returns a canned chat completion.
func fakeLLM(status int, content string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"content": content}},
			},
		})
	}))
}

// TestTriageHappyPath verifies the JSON contract is parsed when the model
// returns valid structured JSON (S-2).
func TestTriageHappyPath(t *testing.T) {
	srv := fakeLLM(200, `{"priority":"urgent","type":"escalation","suggested_action":"call the client"}`)
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	sug, err := c.Triage(context.Background(), "t", "d", "normal", "support")
	if err != nil {
		t.Fatalf("triage: %v", err)
	}
	if sug.Priority != "urgent" || sug.Type != "escalation" {
		t.Fatalf("got %+v", sug)
	}
}

// TestTriageFenceTolerant verifies a ```json fence wrapper is tolerated.
func TestTriageFenceTolerant(t *testing.T) {
	srv := fakeLLM(200, "```json\n{\"priority\":\"high\"}\n```")
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	sug, err := c.Triage(context.Background(), "t", "d", "normal", "support")
	if err != nil {
		t.Fatalf("fence: %v", err)
	}
	if sug.Priority != "high" {
		t.Fatalf("got %+v", sug)
	}
}

// TestTriageParseFallback verifies S-2: non-JSON or empty priority yields an
// error so the caller degrades to a default (never blocks ticket creation).
func TestTriageParseFallback(t *testing.T) {
	for name, content := range map[string]string{
		"prose":   `I think this is urgent.`,
		"empty":   `{"priority":""}`,
		"garbage": `not json`,
		"missing": `{"type":"support"}`,
	} {
		srv := fakeLLM(200, content)
		c := New(srv.URL, "k", "triage-fast")
		_, err := c.Triage(context.Background(), "t", "d", "normal", "support")
		if err == nil {
			t.Fatalf("%s: expected parse error, got nil", name)
		}
		srv.Close()
	}
}

// TestTriageHTTPError verifies non-200 responses degrade gracefully.
func TestTriageHTTPError(t *testing.T) {
	srv := fakeLLM(500, `{}`)
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	if _, err := c.Triage(context.Background(), "t", "d", "normal", "support"); err == nil {
		t.Fatal("expected error on 500")
	}
}

// TestTriageNoModel verifies an empty model fails closed.
func TestTriageNoModel(t *testing.T) {
	c := New("http://x", "k", "")
	if _, err := c.Triage(context.Background(), "t", "d", "normal", "support"); err == nil {
		t.Fatal("expected error with no model")
	}
}

// TestDraftReplyHappyPath verifies the actioning draft parses (P2).
func TestDraftReplyHappyPath(t *testing.T) {
	srv := fakeLLM(200, `{"suggested_reply":"We're on it.","suggested_step":"escalate to engineering","priority":"high","status":"assigned"}`)
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	act, err := c.DraftReply(context.Background(), TicketFields{Title: "t", Detail: "d", Priority: "normal", Type: "support", Status: "open"})
	if err != nil {
		t.Fatalf("draft: %v", err)
	}
	if act.SuggestedReply == "" || act.SuggestedStep == "" {
		t.Fatalf("got %+v", act)
	}
}

// TestDraftReplyParseFallback verifies a non-JSON draft degrades to an error
// (the UI shows it and never writes).
func TestDraftReplyParseFallback(t *testing.T) {
	srv := fakeLLM(200, `I think you should reply politely.`)
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	if _, err := c.DraftReply(context.Background(), TicketFields{Title: "t", Detail: "d", Priority: "normal", Type: "support", Status: "open"}); err == nil {
		t.Fatal("expected parse error on prose")
	}
}

// TestDraftReplyEmptyAction verifies an empty action (no reply, no step)
// returns an error so nothing is applied.
func TestDraftReplyEmptyAction(t *testing.T) {
	srv := fakeLLM(200, `{"suggested_reply":"","suggested_step":""}`)
	defer srv.Close()
	c := New(srv.URL, "k", "triage-fast")
	if _, err := c.DraftReply(context.Background(), TicketFields{Title: "t", Detail: "d", Priority: "normal", Type: "support", Status: "open"}); err == nil {
		t.Fatal("expected error on empty action")
	}
}

// TestDraftReplyNoModel verifies a missing model fails closed.
func TestDraftReplyNoModel(t *testing.T) {
	c := New("http://x", "k", "")
	if _, err := c.DraftReply(context.Background(), TicketFields{Title: "t", Detail: "d", Priority: "normal", Type: "support", Status: "open"}); err == nil {
		t.Fatal("expected error with no model")
	}
}

// TestTrimFence verifies the fence trimmer.
func TestTrimFence(t *testing.T) {
	if got := trimFence("```json\n{\"a\":1}\n```"); got != "{\"a\":1}" {
		t.Fatalf("got %q", got)
	}
	if got := trimFence("{\"a\":1}"); got != "{\"a\":1}" {
		t.Fatalf("plain: got %q", got)
	}
}

// captureLLM records the decoded request body so the behaviour knobs can be
// asserted (the canned-response fake ignores the request).
func captureLLM(t *testing.T, content string) (*httptest.Server, *map[string]any) {
	t.Helper()
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode request: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{"message": map[string]any{"content": content}}},
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &got
}

// TestTriageSendsDefaultKnobs verifies the default temperature/max_tokens ride
// the request (0.2/300) and that the model comes from the client.
func TestTriageSendsDefaultKnobs(t *testing.T) {
	srv, got := captureLLM(t, `{"priority":"normal","type":"support","suggested_action":"a"}`)
	c := New(srv.URL, "k", "triage-fast")
	if _, err := c.Triage(context.Background(), "t", "d", "normal", "support"); err != nil {
		t.Fatalf("triage: %v", err)
	}
	if v, ok := (*got)["temperature"].(float64); !ok || v != DefaultTemperature {
		t.Fatalf("temperature = %v, want %v", (*got)["temperature"], DefaultTemperature)
	}
	if v, ok := (*got)["max_tokens"].(float64); !ok || int(v) != DefaultMaxTokens {
		t.Fatalf("max_tokens = %v, want %v", (*got)["max_tokens"], DefaultMaxTokens)
	}
	if m, _ := (*got)["model"].(string); m != "triage-fast" {
		t.Fatalf("model = %v, want triage-fast", (*got)["model"])
	}
}

// TestConfigureAppliesKnobs verifies the admin knobs take effect on the next
// call, including a legitimate temperature of 0 (deterministic).
func TestConfigureAppliesKnobs(t *testing.T) {
	srv, got := captureLLM(t, `{"priority":"normal","type":"support","suggested_action":"a"}`)
	c := New(srv.URL, "k", "triage-fast")
	c.Configure(0, 512)
	if _, err := c.Triage(context.Background(), "t", "d", "normal", "support"); err != nil {
		t.Fatalf("triage: %v", err)
	}
	if v, ok := (*got)["temperature"].(float64); !ok || v != 0 {
		t.Fatalf("temperature = %v, want 0", (*got)["temperature"])
	}
	if v, ok := (*got)["max_tokens"].(float64); !ok || int(v) != 512 {
		t.Fatalf("max_tokens = %v, want 512", (*got)["max_tokens"])
	}
}

// TestConfigureClampsOutOfRange verifies bad knobs fall back to the defaults
// rather than being sent to the gateway.
func TestConfigureClampsOutOfRange(t *testing.T) {
	c := New("http://x", "k", "triage-fast")
	c.Configure(9, -1)
	temp, max := c.knobs()
	if temp != DefaultTemperature || max != DefaultMaxTokens {
		t.Fatalf("knobs = %v/%v, want defaults", temp, max)
	}
}

// TestSetModelApplies verifies the admin model change rides the next call and
// that an empty model is ignored (keeps the env-configured model).
func TestSetModelApplies(t *testing.T) {
	srv, got := captureLLM(t, `{"priority":"normal","type":"support","suggested_action":"a"}`)
	c := New(srv.URL, "k", "triage-fast")
	c.SetModel("triage-deep")
	c.SetModel("") // ignored
	if _, err := c.Triage(context.Background(), "t", "d", "normal", "support"); err != nil {
		t.Fatalf("triage: %v", err)
	}
	if m, _ := (*got)["model"].(string); m != "triage-deep" {
		t.Fatalf("model = %v, want triage-deep", (*got)["model"])
	}
}
