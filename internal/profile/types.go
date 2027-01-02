package profile

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"subconverter/internal/model"
)

const (
	MaxProfileJSONBytes = 2 << 20
	MaxStaticNodesBytes = 512 << 10
	MaxURLsPerProfile   = 10
	MaxRenames          = 50
	MaxChains           = 50
	MaxFilters          = 50
	MaxGroups           = 100
	MaxGroupMembers     = 2000
	MaxRegexMembers     = 200
	MaxRules            = 10000
	MaxBaseBytes        = 256 << 10
	MaxDNSBytes         = 128 << 10
	MaxCacheBytes       = 4 << 20
)

// ImportedTemplate 是“使用导入的完整配置做模板”时的模板名。
const ImportedTemplate = "@imported"

const spaceKeyAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"

var (
	ErrDisabled             = errors.New("expert mode disabled")
	ErrSelfRegisterDisabled = errors.New("space self-registration disabled")
	ErrStaticNodesDisabled  = errors.New("static nodes disabled")
	ErrUnauthorized         = errors.New("unauthorized")
	ErrNotFound             = errors.New("not found")
	ErrQuotaExceeded        = errors.New("quota exceeded")
	ErrInvalidInput         = errors.New("invalid input")
)

type ChainRuleSpec struct {
	Name   string `json:"name,omitempty"`
	Match  string `json:"match"`
	Dialer string `json:"dialer"`
}

type ProxyGroupSpec struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Members   []string `json:"members"`
	URL       string   `json:"url,omitempty"`
	Interval  int      `json:"interval,omitempty"`
	Tolerance int      `json:"tolerance,omitempty"`
	Extra     string   `json:"extra,omitempty"`
}

type RoutingRuleSpec struct {
	Type      string `json:"type"`
	Value     string `json:"value,omitempty"`
	Policy    string `json:"policy"`
	NoResolve bool   `json:"no_resolve,omitempty"`
	Behavior  string `json:"behavior,omitempty"`
	Format    string `json:"format,omitempty"`
	Options   string `json:"options,omitempty"`
}

type ProfileModules struct {
	DNS    string            `json:"dns,omitempty"`
	Groups []ProxyGroupSpec  `json:"groups,omitempty"`
	Rules  []RoutingRuleSpec `json:"rules,omitempty"`
}

// ProfileBase 保存导入配置中节点、节点组、规则与 DNS 之外的设置，生成订阅时作为模板。
type ProfileBase struct {
	Target   string `json:"target"`
	Name     string `json:"name"`
	Settings string `json:"settings,omitempty"`
}

type ProfileOptions struct {
	Emoji      *bool    `json:"emoji,omitempty"`
	SCV        *bool    `json:"scv,omitempty"`
	UDP        *bool    `json:"udp,omitempty"`
	TFO        *bool    `json:"tfo,omitempty"`
	AppendType bool     `json:"append_type,omitempty"`
	Sort       bool     `json:"sort,omitempty"`
	FDN        *bool    `json:"fdn,omitempty"`
	Expand     bool     `json:"expand,omitempty"`
	Include    []string `json:"include,omitempty"`
	Exclude    []string `json:"exclude,omitempty"`
	Rename     []string `json:"rename,omitempty"`
}

type Profile struct {
	ID            string          `json:"id"`
	OwnerID       string          `json:"owner_id"`
	Name          string          `json:"name"`
	SubToken      string          `json:"sub_token"`
	URLs          []string        `json:"urls,omitempty"`
	StaticNodes   string          `json:"static_nodes,omitempty"`
	Target        string          `json:"target"`
	Ver           int             `json:"ver,omitempty"`
	Template      string          `json:"template,omitempty"`
	List          bool            `json:"list,omitempty"`
	Interval      int             `json:"interval,omitempty"`
	Filename      string          `json:"filename,omitempty"`
	Strict        bool            `json:"strict"`
	SkipFailed    bool            `json:"skip_failed,omitempty"`
	Options       ProfileOptions  `json:"options"`
	Chains        []ChainRuleSpec `json:"chains,omitempty"`
	Modules       *ProfileModules `json:"modules,omitempty"`
	Base          *ProfileBase    `json:"base,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
	LastFetchedAt time.Time       `json:"last_fetched_at,omitempty"`
}

type ProfileInput struct {
	Name        string          `json:"name"`
	URLs        []string        `json:"urls,omitempty"`
	StaticNodes string          `json:"static_nodes,omitempty"`
	Target      string          `json:"target"`
	Ver         int             `json:"ver,omitempty"`
	Template    string          `json:"template,omitempty"`
	List        bool            `json:"list,omitempty"`
	Interval    int             `json:"interval,omitempty"`
	Filename    string          `json:"filename,omitempty"`
	Strict      *bool           `json:"strict,omitempty"`
	SkipFailed  bool            `json:"skip_failed,omitempty"`
	Options     ProfileOptions  `json:"options"`
	Chains      []ChainRuleSpec `json:"chains,omitempty"`
	Modules     *ProfileModules `json:"modules,omitempty"`
	ImportID    string          `json:"import_id,omitempty"`
	// BaseSettings 是用户编辑后的其他设置；为 nil 时沿用导入或已保存的内容。
	BaseSettings *string      `json:"base_settings,omitempty"`
	Base         *ProfileBase `json:"-"`
}

type ProfileSummary struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	SubToken      string    `json:"sub_token"`
	Target        string    `json:"target"`
	Ver           int       `json:"ver,omitempty"`
	Template      string    `json:"template,omitempty"`
	List          bool      `json:"list,omitempty"`
	URLCount      int       `json:"url_count"`
	HasStatic     bool      `json:"has_static"`
	ChainCount    int       `json:"chain_count"`
	UpdatedAt     time.Time `json:"updated_at"`
	LastFetchedAt time.Time `json:"last_fetched_at,omitempty"`
}

type Space struct {
	OwnerID      string    `json:"owner_id"`
	Label        string    `json:"label,omitempty"`
	IssuedBy     string    `json:"issued_by"`
	MaxProfiles  int       `json:"max_profiles,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	LastActiveAt time.Time `json:"last_active_at"`
}

type AdminSpaceSummary struct {
	OwnerID       string    `json:"owner_id"`
	OwnerIDPrefix string    `json:"owner_id_prefix"`
	Label         string    `json:"label,omitempty"`
	IssuedBy      string    `json:"issued_by"`
	ProfileCount  int       `json:"profile_count"`
	MaxProfiles   int       `json:"max_profiles"`
	CreatedAt     time.Time `json:"created_at"`
	LastActiveAt  time.Time `json:"last_active_at"`
}

type Capabilities struct {
	Enabled             bool   `json:"enabled"`
	SelfRegister        bool   `json:"self_register"`
	AllowStaticNodes    bool   `json:"allow_static_nodes"`
	MaxProfilesPerSpace int    `json:"max_profiles_per_space"`
	CacheMode           string `json:"cache_mode"`
}

type CachedSnapshot struct {
	Nodes     []model.Proxy `json:"nodes"`
	UserInfo  string        `json:"user_info,omitempty"`
	BadLines  int           `json:"bad_lines,omitempty"`
	FetchedOK int           `json:"fetched_ok,omitempty"`
	URLsHash  string        `json:"urls_hash"`
	CachedAt  time.Time     `json:"cached_at"`
	// Configs 记录哪些来源本身是完整配置，仅预览缓存使用。
	Configs []SourceConfig `json:"configs,omitempty"`
	// Warnings 记录预览来源提示，仅预览缓存使用；大小计入序列化后的缓存字节。
	Warnings []string `json:"warnings,omitempty"`
}

// SourceConfig 表示第 Index 个订阅是可用作模板的完整配置。
type SourceConfig struct {
	Index  int    `json:"index"`
	Target string `json:"target"`
}

type tokenRecord struct {
	SubToken  string `json:"sub_token"`
	OwnerID   string `json:"owner_id"`
	ProfileID string `json:"profile_id"`
}

func GenerateSpaceKey() (string, error) {
	groups := make([]string, 5)
	for g := range groups {
		buf := make([]byte, 5)
		for i := range buf {
			var b [1]byte
			if _, err := rand.Read(b[:]); err != nil {
				return "", err
			}
			buf[i] = spaceKeyAlphabet[int(b[0])%len(spaceKeyAlphabet)]
		}
		groups[g] = string(buf)
	}
	return "SC-" + strings.Join(groups, "-"), nil
}

func HashSpaceKey(key string) string {
	sum := sha256.Sum256([]byte(strings.ToUpper(strings.TrimSpace(key))))
	return hex.EncodeToString(sum[:])
}

func GenerateSubToken() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func GenerateProfileID() (string, error) {
	var raw [12]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return "pf_" + hex.EncodeToString(raw[:]), nil
}
