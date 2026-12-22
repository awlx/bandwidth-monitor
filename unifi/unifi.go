package unifi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"bandwidth-monitor/httputil"
	"bandwidth-monitor/poller"
	"bandwidth-monitor/wifi"
)

type Client struct {
	baseURL    string
	user       string
	pass       string
	site       string
	interval   time.Duration
	httpClient *http.Client
	mu         sync.RWMutex
	summary    *wifi.Summary
	poller.Runner

	// API variant detection
	unifiOS   bool   // true = UDM/UDR/CloudKey Gen2+, false = legacy controller
	detected  bool   // true once API variant has been determined
	csrfToken string // X-CSRF-Token for UniFi OS
	loggedIn  bool   // true if we have an active session

	// login backoff: after a failed login the next attempt waits at least
	// the poll interval, doubling up to maxLoginBackoff, or as long as the
	// controller asks via Retry-After.
	loginFails int
	nextLogin  time.Time
	now        func() time.Time

	// rate tracking
	lastPoll time.Time
	prevAP   map[string]wifi.ByteSnap // keyed by MAC
	prevSSID map[string]wifi.ByteSnap // keyed by SSID name
	prevCli  map[string]wifi.ByteSnap // keyed by client MAC
}

func New(baseURL, user, pass, site string, pollInterval time.Duration) *Client {
	if site == "" {
		site = "default"
	}
	c := &Client{
		baseURL:    baseURL,
		user:       user,
		pass:       pass,
		site:       site,
		interval:   pollInterval,
		httpClient: httputil.NewInsecureClient(15 * time.Second),
		now:        time.Now,
	}
	c.Runner.Init()
	return c
}

func (c *Client) Run() { c.Runner.Run(c.interval, c.poll) }

func (c *Client) GetSummary() *wifi.Summary {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.summary
}

func (c *Client) Available() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.summary != nil
}

func (c *Client) poll() {
	// Only login if we don't have a session yet
	if !c.loggedIn {
		if err := c.tryLogin(); err != nil {
			if err != errLoginBackoff {
				log.Printf("unifi: login failed: %v", err)
			}
			return
		}
	}
	devices, err := c.fetchDevices()
	if err != nil {
		// If auth error, re-login once and retry
		log.Printf("unifi: fetch devices: %v (re-authenticating)", err)
		c.loggedIn = false
		if err := c.tryLogin(); err != nil {
			if err != errLoginBackoff {
				log.Printf("unifi: re-login failed: %v", err)
			}
			return
		}
		devices, err = c.fetchDevices()
		if err != nil {
			log.Printf("unifi: fetch devices after re-login: %v", err)
			return
		}
	}
	clients, err := c.fetchClients()
	if err != nil {
		log.Printf("unifi: fetch clients: %v", err)
		return
	}

	now := time.Now()
	dt := now.Sub(c.lastPoll).Seconds()
	if c.lastPoll.IsZero() {
		dt = 0
	}

	sum := wifi.BuildSummary("UniFi", c.normalizeAPs(devices), c.normalizeSwitches(devices), c.normalizeClients(clients), dt, c.prevAP, c.prevSSID, c.prevCli)

	// Store current counters for next delta
	newAP, newSSID, newCli := wifi.StoreSnapshots(sum)

	c.mu.Lock()
	c.summary = sum
	c.prevAP = newAP
	c.prevSSID = newSSID
	c.prevCli = newCli
	c.lastPoll = now
	c.mu.Unlock()
}

const (
	maxLoginBackoff    = 15 * time.Minute // cap for the exponential backoff only
	maxRetryAfterDelay = 24 * time.Hour   // sanity bound for a controller's Retry-After
)

var errLoginBackoff = errors.New("login backoff active")

// loginError carries the HTTP status and Retry-After of a rejected login.
type loginError struct {
	status     int
	retryAfter time.Duration
}

func (e *loginError) Error() string { return fmt.Sprintf("login returned status %d", e.status) }

// tryLogin wraps login with a backoff so that a controller that rejects the
// credentials or rate-limits logins is not hit on every poll.
func (c *Client) tryLogin() error {
	if c.now().Before(c.nextLogin) {
		return errLoginBackoff
	}
	err := c.login()
	if err == nil {
		c.loginFails = 0
		c.nextLogin = time.Time{}
		return nil
	}
	c.loginFails++
	delay := c.interval
	for i := 1; i < c.loginFails && delay < maxLoginBackoff; i++ {
		delay *= 2
	}
	if delay > maxLoginBackoff {
		delay = maxLoginBackoff
	}
	var le *loginError
	if errors.As(err, &le) {
		if le.status == http.StatusTooManyRequests && delay < time.Minute {
			delay = time.Minute
		}
		if le.retryAfter > delay {
			delay = le.retryAfter
		}
	}
	c.nextLogin = c.now().Add(delay)
	return fmt.Errorf("%w (next attempt in %s)", err, delay)
}

// parseRetryAfter reads a Retry-After header given in seconds or as an HTTP date.
// Values above maxRetryAfterDelay are clamped (also avoids Duration overflow).
func parseRetryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		if n > int64(maxRetryAfterDelay/time.Second) {
			return maxRetryAfterDelay
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return min(t.Sub(now), maxRetryAfterDelay)
	}
	return 0
}

// postLogin sends the credentials to one login URL and returns the response
// headers on success, or a *loginError for a non-200 answer.
func (c *Client) postLogin(url string, payload []byte) (http.Header, error) {
	resp, err := c.httpClient.Post(url, "application/json", bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, &loginError{
			status:     resp.StatusCode,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), c.now()),
		}
	}
	return resp.Header, nil
}

func (c *Client) login() error {
	payload, _ := json.Marshal(map[string]string{
		"username": c.user,
		"password": c.pass,
	})

	// Auto-detect API variant on first login
	if !c.detected {
		// Try UniFi OS first (UDM/UDR/CloudKey Gen2+, UniFi OS Server)
		hdr, err := c.postLogin(c.baseURL+"/api/auth/login", payload)
		if err == nil {
			c.unifiOS = true
			c.detected = true
			c.loggedIn = true
			c.csrfToken = hdr.Get("X-CSRF-Token")
			log.Printf("unifi: detected UniFi OS controller")
			return nil
		}
		// A rate limit or an authentication refusal on the UniFi OS path
		// means the endpoint exists; trying the legacy path as well would
		// only add a second failed login.
		var le *loginError
		if errors.As(err, &le) && (le.status == http.StatusTooManyRequests || le.status == http.StatusForbidden) {
			return err
		}
		// Fall back to legacy controller
		if _, err := c.postLogin(c.baseURL+"/api/login", payload); err != nil {
			return err
		}
		c.unifiOS = false
		c.detected = true
		c.loggedIn = true
		log.Printf("unifi: detected legacy controller")
		return nil
	}

	// Subsequent logins use the detected variant
	hdr, err := c.postLogin(c.loginURL(), payload)
	if err != nil {
		return err
	}
	if c.unifiOS {
		c.csrfToken = hdr.Get("X-CSRF-Token")
	}
	c.loggedIn = true
	return nil
}

func (c *Client) loginURL() string {
	if c.unifiOS {
		return c.baseURL + "/api/auth/login"
	}
	return c.baseURL + "/api/login"
}

func (c *Client) apiPrefix() string {
	if c.unifiOS {
		return c.baseURL + "/proxy/network/api/s/" + c.site
	}
	return c.baseURL + "/api/s/" + c.site
}

type deviceResponse struct {
	Meta struct {
		RC string `json:"rc"`
	} `json:"meta"`
	Data []rawDevice `json:"data"`
}

type rawDevice struct {
	Type      string    `json:"type"`
	Name      string    `json:"name"`
	Model     string    `json:"model"`
	MAC       string    `json:"mac"`
	IP        string    `json:"ip"`
	Version   string    `json:"version"`
	State     int       `json:"state"`
	NumSta    int       `json:"num_sta"`
	Uptime    int64     `json:"uptime"`
	TxBytes   int64     `json:"tx_bytes"`
	RxBytes   int64     `json:"rx_bytes"`
	Uplink    rawUplink `json:"uplink"`
}

type rawUplink struct {
	UplinkMAC string `json:"uplink_mac"`
}

type clientResponse struct {
	Meta struct {
		RC string `json:"rc"`
	} `json:"meta"`
	Data []rawClient `json:"data"`
}

type rawClient struct {
	MAC      string `json:"mac"`
	Hostname string `json:"hostname"`
	IP       string `json:"ip"`
	ESSID    string `json:"essid"`
	IsWired  bool   `json:"is_wired"`
	TxBytes  int64  `json:"tx_bytes"`
	RxBytes  int64  `json:"rx_bytes"`
	APMAC    string `json:"ap_mac"`
	SwMac    string `json:"sw_mac"`
	Signal   int    `json:"signal"`
	Channel  int    `json:"channel"`
	Radio    string `json:"radio"`
	TxRate   int    `json:"tx_rate"`
	RxRate   int    `json:"rx_rate"`
	DevCat   int    `json:"dev_cat"`
}

func (c *Client) fetchDevices() ([]rawDevice, error) {
	url := c.apiPrefix() + "/stat/device"
	req, _ := http.NewRequest("GET", url, nil)
	if c.unifiOS && c.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var dr deviceResponse
	if err := json.NewDecoder(resp.Body).Decode(&dr); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return dr.Data, nil
}

func (c *Client) fetchClients() ([]rawClient, error) {
	url := c.apiPrefix() + "/stat/sta"
	req, _ := http.NewRequest("GET", url, nil)
	if c.unifiOS && c.csrfToken != "" {
		req.Header.Set("X-CSRF-Token", c.csrfToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var cr clientResponse
	if err := json.NewDecoder(resp.Body).Decode(&cr); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	return cr.Data, nil
}

func (c *Client) normalizeAPs(devices []rawDevice) []wifi.NormalizedAP {
	var aps []wifi.NormalizedAP
	for _, d := range devices {
		if d.Type != "uap" {
			continue
		}
		status := "disconnected"
		if d.State == 1 {
			status = "connected"
		}
		aps = append(aps, wifi.NormalizedAP{
			Name: d.Name, Model: d.Model, MAC: d.MAC, IP: d.IP,
			Version: d.Version, Status: status, NumClients: d.NumSta,
			Uptime: d.Uptime, TxBytes: d.TxBytes, RxBytes: d.RxBytes,
			UplinkMAC: d.Uplink.UplinkMAC,
		})
	}
	return aps
}

func (c *Client) normalizeSwitches(devices []rawDevice) []wifi.NormalizedSwitch {
	var switches []wifi.NormalizedSwitch
	for _, d := range devices {
		if d.Type != "usw" {
			continue
		}
		switches = append(switches, wifi.NormalizedSwitch{
			Name: d.Name, Model: d.Model, MAC: d.MAC, IP: d.IP,
			UplinkMAC: d.Uplink.UplinkMAC,
		})
	}
	return switches
}

func (c *Client) normalizeClients(clients []rawClient) []wifi.NormalizedClient {
	var ncs []wifi.NormalizedClient
	for _, cl := range clients {
		ncs = append(ncs, wifi.NormalizedClient{
			MAC: cl.MAC, Hostname: cl.Hostname, IP: cl.IP, SSID: cl.ESSID,
			APMAC: cl.APMAC, Signal: cl.Signal, Channel: cl.Channel,
			Radio: cl.Radio, TxBytes: cl.TxBytes, RxBytes: cl.RxBytes,
			SwitchMAC:  cl.SwMac,
			DevCat:     cl.DevCat,
			IsWireless: !cl.IsWired,
		})
	}
	return ncs
}

func (c *Client) String() string {
	variant := "legacy"
	if c.unifiOS {
		variant = "unifi-os"
	}
	return fmt.Sprintf("UniFi[%s/s/%s (%s)]", c.baseURL, c.site, variant)
}
