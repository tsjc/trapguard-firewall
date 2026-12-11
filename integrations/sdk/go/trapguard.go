// Package trapguard provides a zero-dependency Go client for the TrapGuard Threat-Intel API.
package trapguard

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type Client struct {
	BaseURL    string
	HTTPClient *http.Client
}

type CheckResult struct {
	Valid          bool     `json:"valid"`
	IP             string   `json:"ip"`
	Blocked        bool     `json:"blocked"`
	Status         string   `json:"status"`
	RiskScore      int      `json:"risk_score"`
	HitCount       int      `json:"hit_count"`
	CountryCode    string   `json:"country_code"`
	ConnectionType string   `json:"connection_type"`
	Categories     []string `json:"categories"`
}

func NewClient(baseURL string) *Client {
	if baseURL == "" {
		baseURL = "https://trapguardfirewall.com"
	}
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 8 * time.Second},
	}
}

func (c *Client) CheckIP(ip string) (*CheckResult, error) {
	u := fmt.Sprintf("%s/api/check/%s", c.BaseURL, url.PathEscape(ip))
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "TrapGuard-Go-SDK/6.4")
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("trapguard API returned HTTP %d", resp.StatusCode)
	}
	var out CheckResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
