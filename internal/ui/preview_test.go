package ui

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thomasteoh/support-service/internal/llmesh"
	"github.com/thomasteoh/support-service/internal/oidc"
	"github.com/thomasteoh/support-service/internal/store"
)

// TestPreviewPages is a manual QA helper: it renders seeded pages to disk so
// they can be screenshotted. Skipped unless PREVIEW_DIR is set.
func TestPreviewPages(t *testing.T) {
	dir := os.Getenv("PREVIEW_DIR")
	if dir == "" {
		t.Skip("PREVIEW_DIR not set")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	srv, err := newTestUI(&fakeStore{}, true)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	ts := []store.Ticket{
		{ID: 42, Title: "Printer jam on floor 2", Status: "open", Priority: "high", Type: "support", Name: "Mara Feld", Company: "Northwind Clinic", Email: "mara@northwind.example", Detail: "The front-office printer stops after every third page. Tried a power cycle; paper tray is full.", Engineer: "Theo Ree", CreatedAt: now.Add(-3 * time.Hour), UpdatedAt: now.Add(-1 * time.Hour)},
		{ID: 41, Title: "Billing export missing GST column", Status: "assigned", Priority: "normal", Type: "billing", Name: "Dev Okafor", Company: "Okafor Legal", CreatedAt: now.Add(-26 * time.Hour)},
		{ID: 39, Title: "Feature request: saved replies", Status: "open", Priority: "low", Type: "feature", Name: "Lena Wu", Company: "Ardent Labs", CreatedAt: now.Add(-48 * time.Hour)},
		{ID: 36, Title: "Cannot reset password on iPad", Status: "closed", Priority: "urgent", Type: "bug", Name: "Samir Patel", Company: "Patel & Co", CreatedAt: now.Add(-120 * time.Hour)},
	}
	comments := []store.Comment{
		{ID: 1, TicketID: 42, Body: "Thanks Mara — we can see the job stuck in the print queue. Reboot the spooler on the floor-2 host and it should clear.", Author: "Theo Ree", CreatedAt: now.Add(-2 * time.Hour)},
		{ID: 2, TicketID: 42, Body: "That fixed it for now, thank you. Will it come back?", Author: "Mara Feld", CreatedAt: now.Add(-1 * time.Hour)},
	}
	sess := &oidc.Session{Name: "Thomas Teoh", Email: "thomas@awry.com.au"}

	write := func(name, tmpl string, data map[string]any) {
		if _, ok := data["Brand"]; !ok {
			data["Brand"] = srv.brand
		}
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := srv.tmpl.ExecuteTemplate(f, tmpl, data); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}

	write("tickets.html", "index", map[string]any{"Tickets": ts, "Session": sess, "CSRF": "tok", "Nav": "tickets"})
	write("empty.html", "index", map[string]any{"Tickets": []store.Ticket{}, "Session": sess, "CSRF": "tok", "Nav": "tickets"})
	write("detail.html", "detail", map[string]any{"Ticket": &ts[0], "Comments": comments, "Session": sess, "CSRF": "tok", "Nav": "tickets", "Triage": TriageView{Priority: "high", Type: "support", SuggestedAction: "Reset the print spooler and confirm the floor-2 queue drains."}})
	write("new-ticket.html", "new-ticket", map[string]any{"Session": sess, "CSRF": "tok", "Nav": "tickets"})
	env := EnvState{BridgeEnv: true, BridgeKeySet: true, WebhookEnv: false, RateLimit: 0, DedupWindow: "1h0m0s", OIDCIssuer: "https://auth.harmonicr.com", StaffRole: "support", AdminRole: "admin", BrandName: "harmonicr Support"}
	base := store.Settings{AIEnabled: true, Model: "triage-fast", Temperature: 0.2, MaxTokens: 300, TicketListLimit: 50}
	write("admin.html", "admin", map[string]any{"Settings": base, "AIURL": "https://llm.harmonicr.com/v1", "Env": env, "BridgeMode": "env", "WebhookMode": "env", "Persisted": true, "Session": sess, "CSRF": "tok", "Nav": "admin", "IsAdmin": true})
	write("admin-ok.html", "admin", map[string]any{"Settings": base, "AIURL": "https://llm.harmonicr.com/v1", "Env": env, "BridgeMode": "env", "WebhookMode": "env", "Persisted": true, "OK": "settings saved", "Session": sess, "CSRF": "tok", "Nav": "admin", "IsAdmin": true})
	off := base
	off.AIEnabled = false
	write("admin-off.html", "admin", map[string]any{"Settings": off, "Env": env, "BridgeMode": "on", "WebhookMode": "off", "Persisted": true, "Session": sess, "CSRF": "tok", "Nav": "admin", "IsAdmin": true})
	// Avatar fallback: a session with no usable name/email renders the generic
	// silhouette (never a "?" glyph).
	anon := &oidc.Session{}
	write("avatar-silhouette.html", "index", map[string]any{"Tickets": []store.Ticket{}, "Session": anon, "CSRF": "tok", "Nav": "tickets"})
	write("comments-noauthor.html", "comments", map[string]any{"Comments": []store.Comment{{ID: 3, TicketID: 42, Body: "No author on this comment.", Author: "", CreatedAt: now.Add(-1 * time.Hour)}}})
	write("login.html", "login", map[string]any{"Brand": srv.brand})
	write("error.html", "error", map[string]any{"Error": "ticket not found", "Session": sess, "Nav": "tickets"})
	write("ai-draft.html", "ai-draft", map[string]any{"TicketID": 42, "CSRF": "tok", "Action": llmesh.Action{SuggestedReply: "Hi Mara — the spooler on floor 2 was wedged. It is clear now; if it recurs, restart the Print Spooler service on the host.", SuggestedStep: "escalate to engineering", Status: "assigned"}})
	write("comments.html", "comments", map[string]any{"Comments": comments})
	write("comments-empty.html", "comments", map[string]any{"Comments": []store.Comment{}})
	write("status.html", "status", map[string]any{"Ticket": &store.Ticket{ID: 42, Status: "closed"}})
	write("status-assigned.html", "status", map[string]any{"Ticket": &store.Ticket{ID: 42, Status: "assigned"}})
}
