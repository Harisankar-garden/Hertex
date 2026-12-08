// Package rules defines the editable policy document that the admin portal
// manages: application control, external-device control and the restricted
// domain allow-list.
//
// The domain model is default-deny. A domain is reachable only when an
// explicit allow rule matches it; every other destination is blocked. This
// package also carries the built-in service catalogue used by the portal's
// domain search, so typing "whatsapp" resolves every related domain and
// sub-domain at once.
package rules

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ErrInvalid is returned when a rule document fails validation.
var ErrInvalid = errors.New("rules: invalid document")

// MaxDomains bounds a single rule document so a malformed request cannot
// exhaust memory or produce an unenforceable policy.
const MaxDomains = 5000

// Application is an allow/block rule for an executable.
//
// Publisher and Hash carry the WDAC identity of the executable. They are
// optional because a rule may name a process only, but when they are present
// they are what the endpoint actually enforces: the agent turns them into
// FilePublisher and FileHash signing rules for the application-control
// policy. A rule that carries either attribute must be an allow rule, because
// WDAC is an allow-list technology and a deny rule cannot express a publisher
// or a hash.
type Application struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Process  string `json:"process,omitempty"`
	Category string `json:"category,omitempty"`
	Allowed  bool   `json:"allowed"`
	// Publisher is the code-signing publisher name, for example
	// "Contoso Ltd". Combined with Product and FileName it forms a WDAC
	// FilePublisher rule.
	Publisher string `json:"publisher,omitempty"`
	// Product is the optional product name that narrows a publisher rule.
	Product string `json:"product,omitempty"`
	// FileName is the optional executable name that narrows a publisher rule.
	FileName string `json:"file_name,omitempty"`
	// Hash is the SHA-256 digest of the executable, lower-case hex. It forms
	// a WDAC FileHash rule and is the strongest form of publisher evidence.
	Hash string `json:"hash,omitempty"`
}

// ExternalDevice is an allow/block rule for a class of removable device.
type ExternalDevice struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Detail  string `json:"detail,omitempty"`
	Allowed bool   `json:"allowed"`
}

// Domain is one explicit domain rule. IncludeSubdomains extends the rule to
// every sub-domain (for example whatsapp.com also covers web.whatsapp.com).
type Domain struct {
	Domain            string `json:"domain"`
	Allowed           bool   `json:"allowed"`
	IncludeSubdomains bool   `json:"include_subdomains"`
	Note              string `json:"note,omitempty"`
}

// Document is the complete editable policy rule set for an organisation.
type Document struct {
	Revision            uint64    `json:"revision"`
	UpdatedAt           time.Time `json:"updated_at"`
	DefaultDomainAction string    `json:"default_domain_action"`
	// AuditOnly puts application control into audit mode: the endpoint
	// evaluates the application rules and reports what it would have blocked
	// without blocking anything. It is how a new application-control policy
	// is rolled out before it is allowed to stop work.
	AuditOnly       bool             `json:"audit_only"`
	Applications    []Application    `json:"applications"`
	ExternalDevices []ExternalDevice `json:"external_devices"`
	Domains         []Domain         `json:"domains"`
}

// Service is a bundled group of related domains (for example WhatsApp).
type Service struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Category string   `json:"category"`
	Domains  []string `json:"domains"`
}

// ResolvedDomain is a catalogue domain with its effective state under the
// current rule document.
type ResolvedDomain struct {
	Domain     string `json:"domain"`
	Allowed    bool   `json:"allowed"`
	Overridden bool   `json:"overridden"`
}

// ResolvedService is a catalogue entry with every related domain resolved.
type ResolvedService struct {
	ID       string           `json:"id"`
	Name     string           `json:"name"`
	Category string           `json:"category"`
	Domains  []ResolvedDomain `json:"domains"`
}

// DefaultDomainActionBlock is the only supported default for the simplified
// product: everything is blocked unless it is explicitly allowed.
const DefaultDomainActionBlock = "block"

// DefaultDocument returns the starter rule set for an organisation that has
// never saved one. It mirrors the bundled catalogue so the portal opens with a
// coherent, reviewable baseline instead of an empty page.
func DefaultDocument() *Document {
	return &Document{
		DefaultDomainAction: DefaultDomainActionBlock,
		Applications: []Application{
			{ID: "chrome", Name: "Google Chrome", Process: "chrome.exe", Category: "Browser", Allowed: true},
			{ID: "edge", Name: "Microsoft Edge", Process: "msedge.exe", Category: "Browser", Allowed: true},
			{ID: "teams", Name: "Microsoft Teams", Process: "Teams.exe", Category: "Meetings", Allowed: true},
			{ID: "vscode", Name: "Visual Studio Code", Process: "Code.exe", Category: "Development", Allowed: true},
			{ID: "whatsapp-desktop", Name: "WhatsApp Desktop", Process: "WhatsApp.exe", Category: "Messaging", Allowed: false},
			{ID: "telegram-desktop", Name: "Telegram Desktop", Process: "Telegram.exe", Category: "Messaging", Allowed: false},
			{ID: "qbittorrent", Name: "qBittorrent", Process: "qbittorrent.exe", Category: "File sharing", Allowed: false},
			{ID: "steam", Name: "Steam", Process: "steam.exe", Category: "Gaming", Allowed: false},
		},
		ExternalDevices: []ExternalDevice{
			{ID: "usb-storage", Name: "USB flash drives", Detail: "Mass storage devices", Allowed: false},
			{ID: "usb-write", Name: "USB write access", Detail: "Writes to removable media", Allowed: false},
			{ID: "usb-keyboard", Name: "USB keyboards", Detail: "HID input devices", Allowed: true},
			{ID: "usb-printer", Name: "USB printers", Detail: "Printers and scanners", Allowed: true},
			{ID: "bluetooth", Name: "Bluetooth transfers", Detail: "File transfer over Bluetooth", Allowed: false},
			{ID: "optical", Name: "Optical drives", Detail: "CD/DVD writers", Allowed: true},
		},
		Domains: []Domain{
			{Domain: "google.com", Allowed: true, IncludeSubdomains: true, Note: "Search and Workspace"},
			{Domain: "microsoft.com", Allowed: true, IncludeSubdomains: true, Note: "Microsoft 365"},
			{Domain: "github.com", Allowed: true, IncludeSubdomains: true, Note: "Source control"},
			{Domain: "slack.com", Allowed: true, IncludeSubdomains: true, Note: "Team chat"},
			{Domain: "zoom.us", Allowed: true, IncludeSubdomains: true, Note: "Meetings"},
			{Domain: "whatsapp.com", Allowed: false, IncludeSubdomains: true, Note: "Blocked by security team"},
			{Domain: "tiktok.com", Allowed: false, IncludeSubdomains: true, Note: "Blocked by security team"},
			{Domain: "facebook.com", Allowed: false, IncludeSubdomains: true, Note: "Blocked by security team"},
		},
	}
}

// NormaliseDomain lower-cases a user-entered domain and strips an optional
// scheme, path, port and leading "www.". It returns an error when the result
// cannot be a hostname.
func NormaliseDomain(value string) (string, error) {
	domain := strings.TrimSpace(strings.ToLower(value))
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	if index := strings.IndexAny(domain, "/?#"); index >= 0 {
		domain = domain[:index]
	}
	if index := strings.Index(domain, ":"); index >= 0 {
		domain = domain[:index]
	}
	domain = strings.TrimSuffix(domain, ".")
	domain = strings.TrimPrefix(domain, "www.")
	if domain == "" {
		return "", fmt.Errorf("%w: domain is empty", ErrInvalid)
	}
	if len(domain) > 253 {
		return "", fmt.Errorf("%w: domain %q is too long", ErrInvalid, domain)
	}
	for _, label := range strings.Split(domain, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("%w: domain %q has an empty or oversized label", ErrInvalid, value)
		}
		for _, char := range label {
			if (char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '_' {
				continue
			}
			return "", fmt.Errorf("%w: domain %q contains invalid characters", ErrInvalid, value)
		}
	}
	if !strings.Contains(domain, ".") {
		return "", fmt.Errorf("%w: domain %q needs at least one dot", ErrInvalid, value)
	}
	return domain, nil
}

// Validate normalises and checks a document in place. It enforces the
// default-deny model and removes duplicate domain rules (last one wins).
func (d *Document) Validate() error {
	if d == nil {
		return fmt.Errorf("%w: document is nil", ErrInvalid)
	}
	if d.DefaultDomainAction == "" {
		d.DefaultDomainAction = DefaultDomainActionBlock
	}
	if d.DefaultDomainAction != DefaultDomainActionBlock {
		return fmt.Errorf("%w: default_domain_action must be %q", ErrInvalid, DefaultDomainActionBlock)
	}
	if len(d.Domains) > MaxDomains {
		return fmt.Errorf("%w: at most %d domain rules are allowed", ErrInvalid, MaxDomains)
	}

	seen := make(map[string]int, len(d.Domains))
	normalised := make([]Domain, 0, len(d.Domains))
	for _, entry := range d.Domains {
		domain, err := NormaliseDomain(entry.Domain)
		if err != nil {
			return err
		}
		entry.Domain = domain
		if index, exists := seen[domain]; exists {
			normalised[index] = entry
			continue
		}
		seen[domain] = len(normalised)
		normalised = append(normalised, entry)
	}
	sort.Slice(normalised, func(i, j int) bool { return normalised[i].Domain < normalised[j].Domain })
	d.Domains = normalised

	for index := range d.Applications {
		application := &d.Applications[index]
		if strings.TrimSpace(application.ID) == "" {
			return fmt.Errorf("%w: application %d has no id", ErrInvalid, index)
		}
		if err := validateApplicationSigning(application); err != nil {
			return err
		}
	}
	for index := range d.ExternalDevices {
		if strings.TrimSpace(d.ExternalDevices[index].ID) == "" {
			return fmt.Errorf("%w: external device %d has no id", ErrInvalid, index)
		}
	}
	return nil
}

// validateApplicationSigning checks the WDAC identity attached to an
// application rule and normalises it.
//
// The attributes are only meaningful on an allow rule: WDAC enforces an
// allow-list, so "block this publisher" is expressed by leaving the publisher
// out of the allow-list rather than by a deny rule. Accepting a publisher on a
// blocked rule would silently create a rule the endpoint can never enforce.
//
// A publisher rule needs a publisher name; the product and file name narrow it
// but are optional. A hash must be a lower-case SHA-256 digest.
func validateApplicationSigning(application *Application) error {
	application.Publisher = strings.TrimSpace(application.Publisher)
	application.Product = strings.TrimSpace(application.Product)
	application.FileName = strings.TrimSpace(application.FileName)
	application.Hash = strings.ToLower(strings.TrimSpace(application.Hash))

	hasPublisher := application.Publisher != ""
	hasHash := application.Hash != ""

	if application.Product != "" && !hasPublisher {
		return fmt.Errorf(
			"%w: application %q has a product but no publisher", ErrInvalid, application.ID)
	}
	if application.FileName != "" && !hasPublisher {
		return fmt.Errorf(
			"%w: application %q has a file name but no publisher", ErrInvalid, application.ID)
	}
	if !hasPublisher && !hasHash {
		return nil
	}
	if !application.Allowed {
		return fmt.Errorf(
			"%w: application %q is blocked; publisher and hash rules only apply to allowed applications",
			ErrInvalid, application.ID)
	}
	if hasHash && !validSHA256(application.Hash) {
		return fmt.Errorf(
			"%w: application %q has an invalid sha256 hash", ErrInvalid, application.ID)
	}
	return nil
}

// validSHA256 reports whether value is a 64-character lower-case hex digest.
func validSHA256(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, char := range value {
		switch {
		case char >= '0' && char <= '9':
		case char >= 'a' && char <= 'f':
		default:
			return false
		}
	}
	return true
}

// Allowed reports whether a hostname may be reached under the document.
// Matching is exact first, then the longest matching parent domain whose rule
// includes sub-domains. Unknown domains fall back to the default action.
func (d *Document) Allowed(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	best := -1
	var match *Domain
	for index := range d.Domains {
		entry := &d.Domains[index]
		if entry.Domain == host {
			return entry.Allowed
		}
		if entry.IncludeSubdomains && strings.HasSuffix(host, "."+entry.Domain) {
			if best == -1 || len(entry.Domain) > len(match.Domain) {
				best = index
				match = entry
			}
		}
	}
	if match != nil {
		return match.Allowed
	}
	return d.DefaultDomainAction == "allow"
}

// Overridden reports whether an explicit rule governs the domain. A parent
// rule that includes sub-domains counts, so web.whatsapp.com is reported as
// governed by the whatsapp.com rule.
func (d *Document) Overridden(domain string) bool {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	for index := range d.Domains {
		entry := &d.Domains[index]
		if entry.Domain == domain {
			return true
		}
		if entry.IncludeSubdomains && strings.HasSuffix(domain, "."+entry.Domain) {
			return true
		}
	}
	return false
}

// SetDomain adds or updates one explicit rule.
func (d *Document) SetDomain(domain string, allowed bool) error {
	normalised, err := NormaliseDomain(domain)
	if err != nil {
		return err
	}
	for index := range d.Domains {
		if d.Domains[index].Domain == normalised {
			d.Domains[index].Allowed = allowed
			return nil
		}
	}
	d.Domains = append(d.Domains, Domain{
		Domain:            normalised,
		Allowed:           allowed,
		IncludeSubdomains: true,
	})
	sort.Slice(d.Domains, func(i, j int) bool { return d.Domains[i].Domain < d.Domains[j].Domain })
	return nil
}

// AllowedDomains returns the explicitly allowed domains, sorted. It is used
// by the per-device report and by the portal's allow-list summary.
func (d *Document) AllowedDomains() []string {
	allowed := make([]string, 0, len(d.Domains))
	for _, entry := range d.Domains {
		if entry.Allowed {
			allowed = append(allowed, entry.Domain)
		}
	}
	sort.Strings(allowed)
	return allowed
}

// Catalogue returns the built-in service catalogue. The portal searches it to
// turn a human name such as "whatsapp" into every related domain.
func Catalogue() []Service {
	return []Service{
		{ID: "whatsapp", Name: "WhatsApp", Category: "Messaging", Domains: []string{"whatsapp.com", "web.whatsapp.com", "whatsapp.net", "static.whatsapp.net", "mmg.whatsapp.net", "whatsapp.org"}},
		{ID: "telegram", Name: "Telegram", Category: "Messaging", Domains: []string{"telegram.org", "web.telegram.org", "t.me", "telegram.me"}},
		{ID: "discord", Name: "Discord", Category: "Messaging", Domains: []string{"discord.com", "discord.gg", "discordapp.com", "discordapp.net"}},
		{ID: "facebook", Name: "Facebook", Category: "Social", Domains: []string{"facebook.com", "www.facebook.com", "m.facebook.com", "messenger.com", "fbcdn.net"}},
		{ID: "instagram", Name: "Instagram", Category: "Social", Domains: []string{"instagram.com", "www.instagram.com", "cdninstagram.com", "ig.me"}},
		{ID: "tiktok", Name: "TikTok", Category: "Social", Domains: []string{"tiktok.com", "www.tiktok.com", "tiktokcdn.com", "tiktokv.com"}},
		{ID: "youtube", Name: "YouTube", Category: "Video", Domains: []string{"youtube.com", "www.youtube.com", "m.youtube.com", "youtu.be", "googlevideo.com", "ytimg.com"}},
		{ID: "netflix", Name: "Netflix", Category: "Video", Domains: []string{"netflix.com", "www.netflix.com", "nflxvideo.net", "nflximg.net"}},
		{ID: "spotify", Name: "Spotify", Category: "Music", Domains: []string{"spotify.com", "open.spotify.com", "scdn.co", "spotifycdn.com"}},
		{ID: "twitter", Name: "X (Twitter)", Category: "Social", Domains: []string{"x.com", "twitter.com", "t.co", "twimg.com"}},
		{ID: "gmail", Name: "Gmail", Category: "Productivity", Domains: []string{"gmail.com", "mail.google.com", "googlemail.com"}},
		{ID: "github", Name: "GitHub", Category: "Development", Domains: []string{"github.com", "api.github.com", "githubusercontent.com", "githubassets.com"}},
		{ID: "chatgpt", Name: "ChatGPT", Category: "AI tools", Domains: []string{"chatgpt.com", "chat.openai.com", "openai.com", "oaistatic.com", "oaiusercontent.com"}},
		{ID: "zoom", Name: "Zoom", Category: "Meetings", Domains: []string{"zoom.us", "zoom.com", "zoomgov.com"}},
		{ID: "teams", Name: "Microsoft Teams", Category: "Meetings", Domains: []string{"teams.microsoft.com", "teams.live.com"}},
		{ID: "steam", Name: "Steam", Category: "Gaming", Domains: []string{"steampowered.com", "store.steampowered.com", "steamcommunity.com", "steamstatic.com"}},
	}
}

// SearchCatalogue returns catalogue services matching a free-text query and
// resolves every related domain against the document.
func SearchCatalogue(document *Document, query string) []ResolvedService {
	query = strings.ToLower(strings.TrimSpace(query))
	services := make([]ResolvedService, 0, len(Catalogue()))
	for _, service := range Catalogue() {
		if query != "" && !serviceMatches(service, query) {
			continue
		}
		resolved := make([]ResolvedDomain, 0, len(service.Domains))
		for _, domain := range service.Domains {
			resolved = append(resolved, ResolvedDomain{
				Domain:     domain,
				Allowed:    document.Allowed(domain),
				Overridden: document.Overridden(domain),
			})
		}
		services = append(services, ResolvedService{
			ID:       service.ID,
			Name:     service.Name,
			Category: service.Category,
			Domains:  resolved,
		})
	}
	return services
}

func serviceMatches(service Service, query string) bool {
	if strings.Contains(strings.ToLower(service.Name), query) ||
		strings.Contains(strings.ToLower(service.Category), query) {
		return true
	}
	for _, domain := range service.Domains {
		if strings.Contains(domain, query) {
			return true
		}
	}
	return false
}

// AgentRules is the agent-facing projection of a rule document. It is the
// JSON body compiled into a signed policy bundle for one endpoint. The shape
// deliberately matches the rule document so the agent decodes one schema
// whether the bundle came from the editable rules or a stored policy.
type AgentRules struct {
	// Revision is the source rule-set revision (advisory).
	Revision uint64 `json:"revision"`
	// Exempt tells the agent to skip enforcement entirely. Administrator
	// workstations are exempt so an admin can never be locked out.
	Exempt bool `json:"exempt"`
	// DefaultDomainAction is the fallback for unlisted domains ("block").
	DefaultDomainAction string `json:"default_domain_action"`
	// AuditOnly tells the endpoint to evaluate application control without
	// blocking, so a new policy can be observed before it is enforced.
	AuditOnly bool `json:"audit_only"`
	// Applications and ExternalDevices are the allow/block lists.
	Applications    []Application    `json:"applications"`
	ExternalDevices []ExternalDevice `json:"external_devices"`
	// Domains are the effective domain rules after per-device overrides.
	Domains []Domain `json:"domains"`
}

// CompileForDevice projects the document onto a single endpoint, applying the
// device's domain overrides. An exempt device receives an empty ruleset with
// the exemption flag set, so the agent has nothing to enforce.
func (d *Document) CompileForDevice(exempt bool, overrides map[string]bool) AgentRules {
	compiled := AgentRules{
		Revision:            d.Revision,
		Exempt:              exempt,
		DefaultDomainAction: d.DefaultDomainAction,
		AuditOnly:           d.AuditOnly,
		Applications:        []Application{},
		ExternalDevices:     []ExternalDevice{},
		Domains:             []Domain{},
	}
	if exempt {
		return compiled
	}
	if compiled.DefaultDomainAction == "" {
		compiled.DefaultDomainAction = DefaultDomainActionBlock
	}

	domains := make([]Domain, len(d.Domains))
	copy(domains, d.Domains)

	index := make(map[string]int, len(domains))
	for i := range domains {
		index[domains[i].Domain] = i
	}
	for domain, allowed := range overrides {
		normalised, err := NormaliseDomain(domain)
		if err != nil {
			continue
		}
		if position, ok := index[normalised]; ok {
			domains[position].Allowed = allowed
			continue
		}
		index[normalised] = len(domains)
		domains = append(domains, Domain{
			Domain:            normalised,
			Allowed:           allowed,
			IncludeSubdomains: true,
		})
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Domain < domains[j].Domain })
	compiled.Domains = domains

	compiled.Applications = append(compiled.Applications, d.Applications...)
	compiled.ExternalDevices = append(compiled.ExternalDevices, d.ExternalDevices...)
	return compiled
}

// FromStored decodes the JSONB columns of a stored rule set into a document.
// It is shared by the inventory read path and the policy compiler so both see
// exactly the same rules.
func FromStored(
	revision uint64,
	updatedAt time.Time,
	defaultAction string,
	auditOnly bool,
	applications, externalDevices, domains []byte,
) (*Document, error) {
	document := &Document{
		Revision:            revision,
		UpdatedAt:           updatedAt.UTC(),
		DefaultDomainAction: defaultAction,
		AuditOnly:           auditOnly,
		Applications:        []Application{},
		ExternalDevices:     []ExternalDevice{},
		Domains:             []Domain{},
	}
	if len(applications) > 0 {
		if err := json.Unmarshal(applications, &document.Applications); err != nil {
			return nil, fmt.Errorf("rules: decode applications: %w", err)
		}
	}
	if len(externalDevices) > 0 {
		if err := json.Unmarshal(externalDevices, &document.ExternalDevices); err != nil {
			return nil, fmt.Errorf("rules: decode external devices: %w", err)
		}
	}
	if len(domains) > 0 {
		if err := json.Unmarshal(domains, &document.Domains); err != nil {
			return nil, fmt.Errorf("rules: decode domains: %w", err)
		}
	}
	return document, nil
}

// EffectiveDomains merges the organisation allow-list with a device's
// overrides. When the device is exempt the list is empty because no rule is
// applied at all.
func EffectiveDomains(document *Document, exempt bool, overrides map[string]bool) []string {
	if exempt {
		return []string{}
	}
	allowed := make(map[string]bool, len(document.Domains))
	for _, entry := range document.Domains {
		if entry.Allowed {
			allowed[entry.Domain] = true
		}
	}
	for domain, isAllowed := range overrides {
		normalised, err := NormaliseDomain(domain)
		if err != nil {
			continue
		}
		if isAllowed {
			allowed[normalised] = true
		} else {
			delete(allowed, normalised)
		}
	}
	result := make([]string, 0, len(allowed))
	for domain := range allowed {
		result = append(result, domain)
	}
	sort.Strings(result)
	return result
}
