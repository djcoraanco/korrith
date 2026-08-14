package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/G360Pmk/Korrith/agent/internal/state"
)

// FetchWPChecksums asks KORRITH (not WordPress.org) for the authoritative core checksums for a version +
// locale. This is the file-integrity collector's ONLY network call, and it goes to the agent's single
// destination (the Korrith base URL), authenticated by the same scoped credential as evidence posts. The
// server proxies + caches api.wordpress.org, so the agent never makes a direct WordPress.org call.
//
// Returns an error on any non-200 or malformed/empty response -- the collector routes that to UNAVAILABLE
// (an empty checksum map would let it hash nothing and falsely report clean).
func FetchWPChecksums(ctx context.Context, client *http.Client, baseURL string, enr *state.Enrollment, version, locale string) (map[string]string, error) {
	q := url.Values{}
	q.Set("version", version)
	q.Set("locale", locale)
	q.Set("agentId", enr.AgentID)
	reqURL := joinURL(baseURL, "/api/agents/wp-checksums") + "?" + q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("x-agent-id", enr.AgentID)
	req.Header.Set("x-agent-credential", enr.Credential) // the scoped credential authenticates the agent
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("checksums request: %w", err)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20)) // core checksum maps are well under 8 MiB
	if resp.StatusCode != http.StatusOK {
		var out struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(rb, &out)
		return nil, fmt.Errorf("checksums rejected (status %d): %s", resp.StatusCode, out.Reason)
	}
	var out struct {
		OK        bool              `json:"ok"`
		Checksums map[string]string `json:"checksums"`
	}
	if err := json.Unmarshal(rb, &out); err != nil {
		return nil, fmt.Errorf("checksums parse: %w", err)
	}
	if !out.OK || len(out.Checksums) == 0 {
		return nil, fmt.Errorf("checksums response carried no checksums")
	}
	return out.Checksums, nil
}
