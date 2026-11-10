package session

import (
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
)

// CookieJar manages cookies with proper domain and path scoping
// Cookies are stored by domain, then by (path, name) tuple
type CookieJar struct {
	mu sync.RWMutex
	// Primary key: domain (normalized)
	// Secondary key: path + "\x00" + name
	cookies map[string]map[string]*CookieData
	// lastCreated is the creation time store gave the last cookie it stored.
	lastCreated time.Time
}

// CookieData extends CookieState with creation time for sorting
type CookieData struct {
	Name      string
	Value     string
	Domain    string // Normalized domain (with leading dot for domain cookies)
	HostOnly  bool   // True if cookie should only be sent to exact host
	Path      string
	Expires   *time.Time
	MaxAge    int // 0: absent; <0: delete now; >0: lifetime in seconds
	Secure    bool
	HttpOnly  bool
	SameSite  string
	CreatedAt time.Time
}

// NewCookieJar creates a new empty cookie jar
func NewCookieJar() *CookieJar {
	return &CookieJar{
		cookies: make(map[string]map[string]*CookieData),
	}
}

// canonicalHost is a request host as the jar keys it: lowercase, without a
// port ("example.com:443", "[::1]:443") or the brackets of an IPv6 address. A
// bare IPv6 address ("::1") is kept whole: its colons are not a port.
func canonicalHost(host string) string {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		return h
	}
	return strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
}

// cookieKey generates a unique key for a cookie within a domain
func cookieKey(path, name string) string {
	return path + "\x00" + name
}

// Set takes a cookie from a Set-Cookie header of a response to requestHost
// and requestPath, over HTTPS when requestSecure, as RFC 6265 section 5.3 has
// a browser store it (see receive for its expiry). A Domain makes it a domain
// cookie when the host is under it; one naming another site, or a public
// suffix other than the host itself, is refused, so no site can set a cookie
// for every site under a suffix (com.au, myshopify.com). Without a Path, or
// with one that does not start with "/", its path is the request path's
// directory. A Secure cookie from plain HTTP is refused.
func (j *CookieJar) Set(requestHost, requestPath string, cookie *CookieData, requestSecure bool) {
	j.mu.Lock()
	defer j.mu.Unlock()

	requestHost = canonicalHost(requestHost)

	// A Domain attribute loses its leading dot (5.2.3). The jar keeps a domain
	// cookie under the domain with a dot in front, and a host-only one under
	// the host.
	domain := requestHost
	hostOnly := true
	if attribute := strings.TrimPrefix(strings.ToLower(cookie.Domain), "."); attribute != "" {
		// A public suffix is no domain to share cookies across (5.3 step 5),
		// unless it is the host itself, which then gets a host-only cookie.
		suffix, _ := publicsuffix.PublicSuffix(attribute)
		switch {
		case suffix == attribute && attribute != requestHost:
			return
		case suffix == attribute:
		case !isDomainMatch(requestHost, attribute):
			return // a domain the host is not under
		default:
			domain = "." + attribute
			hostOnly = false
		}
	}

	// Secure cookies can only be set over HTTPS
	if cookie.Secure && !requestSecure {
		return // Reject
	}

	path := cookie.Path
	if path == "" || path[0] != '/' {
		path = defaultPath(requestPath)
	}

	stored := &CookieData{
		Name:     cookie.Name,
		Value:    cookie.Value,
		Domain:   domain,
		HostOnly: hostOnly,
		Path:     path,
		Expires:  cookie.Expires,
		MaxAge:   cookie.MaxAge,
		Secure:   cookie.Secure,
		HttpOnly: cookie.HttpOnly,
		SameSite: cookie.SameSite,
	}
	j.receive(stored, time.Now())
}

// defaultPath is a cookie's path when its Set-Cookie gives none: the request
// path's directory (RFC 6265 5.1.4), "/" for a path with no directory.
func defaultPath(requestPath string) string {
	if requestPath == "" || requestPath[0] != '/' {
		return "/"
	}
	i := strings.LastIndexByte(requestPath, '/')
	if i == 0 {
		return "/"
	}
	return requestPath[:i]
}

// receive stores a cookie that just arrived on a Set-Cookie header, where
// Max-Age wins over Expires (RFC 6265 5.3 step 3). The caller must hold j.mu.
func (j *CookieJar) receive(cookie *CookieData, now time.Time) {
	resolveMaxAge(cookie, now)
	capExpires(cookie, now)
	j.store(cookie, now)
}

// resolveMaxAge turns a positive Max-Age into an absolute deadline. Do it
// once, on receipt: a copy carries that deadline and must not restart it.
func resolveMaxAge(cookie *CookieData, now time.Time) {
	cookie.MaxAge = capMaxAge(cookie.MaxAge)
	if cookie.MaxAge > 0 {
		expires := now.Add(time.Duration(cookie.MaxAge) * time.Second)
		cookie.Expires = &expires
	}
}

// capExpires applies Chromium's 400-day cap to an Expires as well
// (CanonicalCookie::ValidateAndAdjustExpiryDate caps the expiry however it was
// given), so a cookie dated years ahead lives 400 days from when it is set.
func capExpires(cookie *CookieData, now time.Time) {
	if limit := now.Add(maxCookieAgeSeconds * time.Second); cookie.Expires != nil && cookie.Expires.After(limit) {
		cookie.Expires = &limit
	}
}

// capMaxAge applies Chromium's 400-day cap to a Max-Age from any source:
// parseMaxAge caps a Set-Cookie header's, but SetCookie and saved state from
// older releases hand the jar theirs directly. The cap also keeps the value
// inside 32 bits, which the bindings read it as.
func capMaxAge(maxAge int) int {
	return min(maxAge, maxCookieAgeSeconds)
}

// store inserts an already scoped cookie. The caller must hold j.mu.
func (j *CookieJar) store(cookie *CookieData, now time.Time) {
	domain := cookie.Domain
	key := cookieKey(cookie.Path, cookie.Name)
	if cookie.MaxAge < 0 || (cookie.Expires != nil && !cookie.Expires.After(now)) {
		delete(j.cookies[domain], key)
		if len(j.cookies[domain]) == 0 {
			delete(j.cookies, domain)
		}
		return
	}

	if previous := j.cookies[domain][key]; previous != nil &&
		(previous.Expires == nil || previous.Expires.After(now)) {
		// Replacing a live cookie keeps its header ordering, not its old TTL.
		cookie.CreatedAt = previous.CreatedAt
	} else {
		// Later than any cookie stored before, even on a clock too coarse to
		// tell two apart, so that cookies keep the order they were set in
		// (one response's Set-Cookie headers, say), as they do in Chrome.
		if !now.After(j.lastCreated) {
			now = j.lastCreated.Add(time.Nanosecond)
		}
		j.lastCreated = now
		cookie.CreatedAt = now
	}
	if j.cookies[domain] == nil {
		j.cookies[domain] = make(map[string]*CookieData)
	}
	j.cookies[domain][key] = cookie
}

// Get returns all cookies that should be sent for a request
// requestHost is the target host
// requestPath is the request path
// requestSecure is true if the request is over HTTPS
func (j *CookieJar) Get(requestHost, requestPath string, requestSecure bool) []*CookieData {
	j.mu.RLock()
	defer j.mu.RUnlock()

	requestHost = canonicalHost(requestHost)

	if requestPath == "" {
		requestPath = "/"
	}

	now := time.Now()
	var matches []*CookieData

	// Check all domains that might match
	for domain, domainCookies := range j.cookies {
		// Check if this domain matches the request host
		if !j.domainMatchesHost(domain, requestHost) {
			continue
		}

		for _, cookie := range domainCookies {
			// Host-only check
			if cookie.HostOnly && domain != requestHost {
				continue
			}

			// Path match
			if !isPathMatch(requestPath, cookie.Path) {
				continue
			}

			// Secure check
			if cookie.Secure && !requestSecure {
				continue
			}

			// Expiration check
			if cookie.Expires != nil && !cookie.Expires.After(now) {
				continue
			}

			matches = append(matches, cookie)
		}
	}

	// The Cookie header's order (RFC 6265 5.4 step 2, and Chrome's
	// CookieSorter): longer path first, then older creation time first. The
	// jar gives the cookies it stores distinct creation times (see put), but
	// imported ones can share one, and the matches come out of maps in no
	// order, so ties go by domain, path and name, for one order every time.
	sort.Slice(matches, func(i, k int) bool {
		a, b := matches[i], matches[k]
		switch {
		case len(a.Path) != len(b.Path):
			return len(a.Path) > len(b.Path)
		case !a.CreatedAt.Equal(b.CreatedAt):
			return a.CreatedAt.Before(b.CreatedAt)
		case a.Domain != b.Domain:
			return a.Domain < b.Domain
		case a.Path != b.Path:
			return a.Path < b.Path
		}
		return a.Name < b.Name
	})

	return matches
}

// GetAll returns all non-expired cookies with full metadata
func (j *CookieJar) GetAll() []CookieState {
	j.mu.RLock()
	defer j.mu.RUnlock()

	now := time.Now()
	var result []CookieState

	for _, domainCookies := range j.cookies {
		for _, c := range domainCookies {
			// Skip expired cookies
			if c.Expires != nil && !c.Expires.After(now) {
				continue
			}
			result = append(result, c.state())
		}
	}

	// Sort by domain, then path, then name for deterministic output
	sort.Slice(result, func(i, k int) bool {
		if result[i].Domain != result[k].Domain {
			return result[i].Domain < result[k].Domain
		}
		if result[i].Path != result[k].Path {
			return result[i].Path < result[k].Path
		}
		return result[i].Name < result[k].Name
	})

	return result
}

// SetSimple sets a cookie with full metadata.
// If domain is empty, creates a global cookie (sent to all domains).
// If domain is provided, normalizes it and stores as a domain-scoped cookie.
func (j *CookieJar) SetSimple(name, value, domain, path string, secure, httpOnly bool, sameSite string, maxAge int, expires *time.Time) {
	j.mu.Lock()
	defer j.mu.Unlock()

	hostOnly := false
	if domain == "" {
		// Global cookie — matches all domains
	} else {
		// Normalize domain
		domain = strings.ToLower(domain)
		if !strings.HasPrefix(domain, ".") {
			// Bare domain → host-only cookie
			hostOnly = true
		}
	}

	if path == "" {
		path = "/"
	}

	cookie := &CookieData{
		Name:     name,
		Value:    value,
		Domain:   domain,
		HostOnly: hostOnly,
		Path:     path,
		Expires:  expires,
		MaxAge:   capMaxAge(maxAge),
		Secure:   secure,
		HttpOnly: httpOnly,
		SameSite: sameSite,
	}
	now := time.Now()
	// A cookie read back from GetCookies carries both fields, with Expires
	// already resolved from Max-Age. Resolving again would restart its clock
	// on every copy, so Max-Age only counts when no Expires came with it.
	if expires == nil {
		resolveMaxAge(cookie, now)
	}
	capExpires(cookie, now)
	j.store(cookie, now)
}

// Delete removes cookies by name. If domain is empty, removes ALL cookies with
// that name across all domains. If domain is provided, removes only from that domain.
func (j *CookieJar) Delete(name, domain string) {
	j.mu.Lock()
	defer j.mu.Unlock()

	if domain == "" {
		// Delete from all domains
		for d, domainCookies := range j.cookies {
			for key, cookie := range domainCookies {
				if cookie.Name == name {
					delete(domainCookies, key)
				}
			}
			if len(domainCookies) == 0 {
				delete(j.cookies, d)
			}
		}
	} else {
		// Normalize and delete from specific domain
		domain = strings.ToLower(domain)
		domainCookies, ok := j.cookies[domain]
		if !ok {
			return
		}
		for key, cookie := range domainCookies {
			if cookie.Name == name {
				delete(domainCookies, key)
			}
		}
		if len(domainCookies) == 0 {
			delete(j.cookies, domain)
		}
	}
}

// Clear removes all cookies
func (j *CookieJar) Clear() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.cookies = make(map[string]map[string]*CookieData)
}

// ClearExpired removes all expired cookies
func (j *CookieJar) ClearExpired() {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()
	for domain, domainCookies := range j.cookies {
		for key, cookie := range domainCookies {
			if cookie.Expires != nil && !cookie.Expires.After(now) {
				delete(domainCookies, key)
			}
		}
		if len(domainCookies) == 0 {
			delete(j.cookies, domain)
		}
	}
}

// Count returns the total number of cookies across all domains
func (j *CookieJar) Count() int {
	j.mu.RLock()
	defer j.mu.RUnlock()

	count := 0
	for _, domainCookies := range j.cookies {
		count += len(domainCookies)
	}
	return count
}

// Export exports all cookies grouped by domain for serialization
func (j *CookieJar) Export() map[string][]CookieState {
	j.mu.RLock()
	defer j.mu.RUnlock()

	now := time.Now()
	result := make(map[string][]CookieState)

	for domain, domainCookies := range j.cookies {
		var cookies []CookieState
		for _, c := range domainCookies {
			// Skip expired cookies
			if c.Expires != nil && !c.Expires.After(now) {
				continue
			}
			cookies = append(cookies, c.state())
		}
		if len(cookies) > 0 {
			result[domain] = cookies
		}
	}

	return result
}

// Import imports cookies from the v5 format (domain-keyed)
func (j *CookieJar) Import(cookies map[string][]CookieState) {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()

	for domain, domainCookies := range cookies {
		if j.cookies[domain] == nil {
			j.cookies[domain] = make(map[string]*CookieData)
		}

		for _, c := range domainCookies {
			// Skip expired cookies
			if c.MaxAge < 0 || (c.Expires != nil && !c.Expires.After(now)) {
				continue
			}

			path := c.Path
			if path == "" {
				path = "/"
			}

			// Determine if host-only based on domain format
			hostOnly := !strings.HasPrefix(c.Domain, ".")

			// Use saved CreatedAt if available, otherwise use current time
			createdAt := now
			if c.CreatedAt != nil {
				createdAt = *c.CreatedAt
			}

			j.cookies[domain][cookieKey(path, c.Name)] = &CookieData{
				Name:      c.Name,
				Value:     c.Value,
				Domain:    c.Domain,
				HostOnly:  hostOnly,
				Path:      path,
				Expires:   c.Expires,
				MaxAge:    capMaxAge(c.MaxAge),
				Secure:    c.Secure,
				HttpOnly:  c.HttpOnly,
				SameSite:  c.SameSite,
				CreatedAt: createdAt,
			}
		}
	}
}

// ImportV4 imports cookies from the v4 format (flat list)
func (j *CookieJar) ImportV4(cookies []CookieState) {
	j.mu.Lock()
	defer j.mu.Unlock()

	now := time.Now()

	for _, c := range cookies {
		// Skip expired cookies
		if c.MaxAge < 0 || (c.Expires != nil && !c.Expires.After(now)) {
			continue
		}

		// Determine domain key
		domain := c.Domain
		hostOnly := false

		if domain == "" {
			// No domain in v4 means it was stored by name only
			// We'll store it as a "global" cookie
			domain = ""
		} else {
			// Normalize domain
			domain = strings.ToLower(domain)
			if !strings.HasPrefix(domain, ".") {
				hostOnly = true
			}
		}

		path := c.Path
		if path == "" {
			path = "/"
		}

		if j.cookies[domain] == nil {
			j.cookies[domain] = make(map[string]*CookieData)
		}

		j.cookies[domain][cookieKey(path, c.Name)] = &CookieData{
			Name:      c.Name,
			Value:     c.Value,
			Domain:    domain,
			HostOnly:  hostOnly,
			Path:      path,
			Expires:   c.Expires,
			MaxAge:    capMaxAge(c.MaxAge),
			Secure:    c.Secure,
			HttpOnly:  c.HttpOnly,
			SameSite:  c.SameSite,
			CreatedAt: now,
		}
	}
}

// domainMatchesHost checks if a cookie domain matches a request host
func (j *CookieJar) domainMatchesHost(cookieDomain, requestHost string) bool {
	// Empty domain (global cookies) matches everything
	if cookieDomain == "" {
		return true
	}

	// Exact match (for host-only cookies stored without dot)
	if cookieDomain == requestHost {
		return true
	}

	// Domain cookie (with leading dot)
	if strings.HasPrefix(cookieDomain, ".") {
		domainWithoutDot := cookieDomain[1:]
		// Matches the domain itself
		if requestHost == domainWithoutDot {
			return true
		}
		// Matches subdomains
		if strings.HasSuffix(requestHost, cookieDomain) {
			return true
		}
	}

	return false
}

// isDomainMatch reports whether host domain-matches domain (RFC 6265 5.1.3):
// it is domain, or a host name (not an IP address) under it.
func isDomainMatch(host, domain string) bool {
	return host == domain || (strings.HasSuffix(host, "."+domain) && net.ParseIP(host) == nil)
}

// isPathMatch checks if request path matches cookie path
func isPathMatch(requestPath, cookiePath string) bool {
	if requestPath == cookiePath {
		return true
	}

	// Cookie path must be a prefix of request path
	if strings.HasPrefix(requestPath, cookiePath) {
		// Exact prefix match with /
		if strings.HasSuffix(cookiePath, "/") {
			return true
		}
		// Or the next char in request path is /
		if len(requestPath) > len(cookiePath) && requestPath[len(cookiePath)] == '/' {
			return true
		}
	}

	return false
}

// state is the cookie as the jar reports it.
func (c *CookieData) state() CookieState {
	createdAt := c.CreatedAt
	return CookieState{
		Name:      c.Name,
		Value:     c.Value,
		Domain:    c.Domain,
		Path:      c.Path,
		Expires:   c.Expires,
		MaxAge:    capMaxAge(c.MaxAge),
		Secure:    c.Secure,
		HttpOnly:  c.HttpOnly,
		SameSite:  c.SameSite,
		CreatedAt: &createdAt,
	}
}

// For returns the cookies a request to requestHost and requestPath, over
// HTTPS when requestSecure, carries, in the order its Cookie header lists them.
func (j *CookieJar) For(requestHost, requestPath string, requestSecure bool) []CookieState {
	cookies := j.Get(requestHost, requestPath, requestSecure)
	states := make([]CookieState, len(cookies))
	for i, c := range cookies {
		states[i] = c.state()
	}
	return states
}

// BuildCookieHeader builds the Cookie header value for a request
func (j *CookieJar) BuildCookieHeader(requestHost, requestPath string, requestSecure bool) string {
	cookies := j.Get(requestHost, requestPath, requestSecure)
	if len(cookies) == 0 {
		return ""
	}

	var parts []string
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}

	return strings.Join(parts, "; ")
}
