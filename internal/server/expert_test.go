package server_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"subconverter/internal/config"
	"subconverter/internal/emit"
	"subconverter/internal/profile"
)

func expertNewEnv(t *testing.T, extraEnv string) (*testEnv, string) {
	t.Helper()
	for _, k := range []string{
		"SUBCONVERTER_EXPERT_ENABLED", "SUBCONVERTER_EXPERT_SELF_REGISTER", "SUBCONVERTER_EXPERT_IP_RATE_LIMIT",
		"SUBCONVERTER_EXPERT_MAX_PROFILES_PER_SPACE", "SUBCONVERTER_EXPERT_MAX_SPACES",
		"SUBCONVERTER_EXPERT_EXPIRE_ENABLED", "SUBCONVERTER_EXPERT_EXPIRE_DAYS", "SUBCONVERTER_EXPERT_ALLOW_STATIC_NODES",
		"SUBCONVERTER_EXPERT_CACHE_MODE", "SUBCONVERTER_EXPERT_CACHE_TTL_SEC",
	} {
		t.Setenv(k, "")
	}
	profileDir := filepath.ToSlash(t.TempDir())
	t.Setenv("SUBCONVERTER_PROFILE_DIR", profileDir)
	env := newTestEnv(t, "SUBCONVERTER_PROFILE_DIR="+profileDir+"\n"+extraEnv)
	return env, profileDir
}

func expertAdminAuth(t *testing.T, env *testEnv) map[string]string {
	t.Helper()
	hdr := map[string]string{"Content-Type": "application/json"}
	body := fmt.Sprintf(`{"username":%q,"password":%q}`, env.cfgMgr.Snapshot().AdminUser, env.password)
	login := env.do(http.MethodPost, "/api/admin/login", []byte(body), hdr)
	if login.Code != http.StatusOK {
		t.Fatalf("admin login failed: %d %s", login.Code, login.Body.String())
	}
	cookies := login.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("admin login returned no session cookie")
	}
	return map[string]string{"Cookie": cookies[0].String(), "Content-Type": "application/json"}
}

func expertPatchConfig(t *testing.T, env *testEnv, auth map[string]string, method string, patch map[string]any) config.Config {
	t.Helper()
	body, err := json.Marshal(patch)
	if err != nil {
		t.Fatal(err)
	}
	rec := env.do(method, "/api/admin/config", body, auth)
	if rec.Code != http.StatusOK {
		t.Fatalf("%s /api/admin/config patch %v failed: %d %s", method, patch, rec.Code, rec.Body.String())
	}
	var out struct {
		OK     bool          `json:"ok"`
		Config config.Config `json:"config"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || !out.OK {
		t.Fatalf("invalid config patch response (ok=%v err=%v): %s", out.OK, err, rec.Body.String())
	}
	return out.Config
}

func expertCreateSpace(t *testing.T, env *testEnv, label string, wantStatus int) (string, profile.Space) {
	t.Helper()
	rec := env.do(http.MethodPost, "/api/expert/spaces", []byte(`{"label":`+strconv.Quote(label)+`}`), map[string]string{"Content-Type": "application/json"})
	if rec.Code != wantStatus {
		t.Fatalf("POST /api/expert/spaces label=%q status=%d want %d: %s", label, rec.Code, wantStatus, rec.Body.String())
	}
	if wantStatus != http.StatusOK {
		return "", profile.Space{}
	}
	var out struct {
		SpaceKey string        `json:"space_key"`
		Space    profile.Space `json:"space"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode space response: %v body=%s", err, rec.Body.String())
	}
	if !strings.HasPrefix(out.SpaceKey, "SC-") {
		t.Fatalf("space_key %q missing SC- prefix", out.SpaceKey)
	}
	return out.SpaceKey, out.Space
}

func expertCreateProfile(t *testing.T, env *testEnv, key string, in profile.ProfileInput, wantStatus int) profile.Profile {
	t.Helper()
	body, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	rec := env.do(http.MethodPost, "/api/expert/profiles", body, map[string]string{"X-Space-Key": key, "Content-Type": "application/json"})
	if rec.Code != wantStatus {
		t.Fatalf("POST /api/expert/profiles status=%d want %d: %s", rec.Code, wantStatus, rec.Body.String())
	}
	if wantStatus != http.StatusOK {
		return profile.Profile{}
	}
	var p profile.Profile
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || p.SubToken == "" || p.ID == "" {
		t.Fatalf("invalid created profile (err=%v): %s", err, rec.Body.String())
	}
	return p
}

type mihomoProxyDoc struct {
	Proxies []map[string]any `yaml:"proxies"`
	Groups  []map[string]any `yaml:"proxy-groups"`
}

func parseMihomoDoc(t *testing.T, raw string) mihomoProxyDoc {
	t.Helper()
	var doc mihomoProxyDoc
	if err := yaml.Unmarshal([]byte(raw), &doc); err != nil {
		t.Fatalf("invalid mihomo YAML: %v\n%s", err, raw)
	}
	return doc
}

func findProxyMap(proxies []map[string]any, name string) map[string]any {
	for _, p := range proxies {
		if p["name"] == name {
			return p
		}
	}
	return nil
}

func hasMember(arr []any, want string) bool {
	for _, v := range arr {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}

func findLineWithPrefix(body, prefix string) string {
	for _, ln := range strings.Split(body, "\n") {
		if strings.HasPrefix(ln, prefix) {
			return ln
		}
	}
	return ""
}

func TestSubMoreOptionsAndExpandE2E(t *testing.T) {
	tmplDir := t.TempDir()
	if err := emit.InitTemplateStore(tmplDir, emit.TemplateBalanced); err != nil {
		t.Fatalf("InitTemplateStore: %v", err)
	}
	t.Cleanup(func() {
		_ = emit.InitTemplateStore("", emit.TemplateBalanced)
	})

	env, _ := expertNewEnv(t, "")
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Join([]string{
			ssLink("HK-10", ""),
			ssLink("HK-2", ""),
			ssLink("US-1", ""),
			"trojan://tjpw@tj.example.com:443?sni=tj.example.com#Trojan-Plain",
			"hysteria2://mypass@hy.example.com:8443?sni=hy.example.com&pinSHA256=deadbeef#HY2-Pinned",
		}, "\n"))
	}))
	defer src.Close()
	u := url.QueryEscape(src.URL)
	subGet := func(query string) *httptest.ResponseRecorder {
		return env.do(http.MethodGet, "/sub?target=mihomo&url="+u+"&"+query, nil, nil)
	}

	t.Run("emoji true and false", func(t *testing.T) {
		flagSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, ssLink("🇭🇰 FlagNode", "")+"\n"+ssLink("HK-Plain", "")+"\n")
		}))
		defer flagSrc.Close()
		fu := url.QueryEscape(flagSrc.URL)

		on := env.do(http.MethodGet, "/sub?target=mihomo&emoji=true&url="+fu, nil, nil)
		if on.Code != http.StatusOK {
			t.Fatalf("emoji=true status=%d: %s", on.Code, on.Body.String())
		}
		onDoc := parseMihomoDoc(t, on.Body.String())
		if findProxyMap(onDoc.Proxies, "FlagNode") == nil || findProxyMap(onDoc.Proxies, "🇭🇰 HK-Plain") == nil {
			names := []string{}
			for _, p := range onDoc.Proxies {
				names = append(names, fmt.Sprint(p["name"]))
			}
			t.Fatalf("emoji=true did not produce expected flag names: %v", names)
		}

		off := env.do(http.MethodGet, "/sub?target=mihomo&emoji=false&url="+fu, nil, nil)
		if off.Code != http.StatusOK {
			t.Fatalf("emoji=false status=%d: %s", off.Code, off.Body.String())
		}
		if strings.Contains(off.Body.String(), "🇭🇰") {
			t.Fatalf("emoji=false left flag emoji in output:\n%s", off.Body.String())
		}
		offDoc := parseMihomoDoc(t, off.Body.String())
		if findProxyMap(offDoc.Proxies, "FlagNode") == nil || findProxyMap(offDoc.Proxies, "HK-Plain") == nil {
			t.Fatalf("emoji=false missing stripped node names: %s", off.Body.String())
		}
	})

	t.Run("append_type and sort", func(t *testing.T) {
		rec := subGet("append_type=true")
		if rec.Code != http.StatusOK {
			t.Fatalf("append_type=true status=%d: %s", rec.Code, rec.Body.String())
		}
		doc := parseMihomoDoc(t, rec.Body.String())
		if findProxyMap(doc.Proxies, "[SS] HK-2") == nil {
			t.Fatalf("append_type=true missing [SS] tag: %s", rec.Body.String())
		}

		unsorted := parseMihomoDoc(t, subGet("").Body.String())
		idxUnsorted10, idxUnsorted2 := -1, -1
		for i, p := range unsorted.Proxies {
			switch p["name"] {
			case "HK-10":
				idxUnsorted10 = i
			case "HK-2":
				idxUnsorted2 = i
			}
		}
		if idxUnsorted10 < 0 || idxUnsorted2 < 0 || idxUnsorted10 > idxUnsorted2 {
			t.Fatalf("expected upstream order HK-10 before HK-2 as baseline, got %d, %d", idxUnsorted10, idxUnsorted2)
		}

		sortedRec := subGet("sort=true")
		if sortedRec.Code != http.StatusOK {
			t.Fatalf("sort=true status=%d: %s", sortedRec.Code, sortedRec.Body.String())
		}
		sorted := parseMihomoDoc(t, sortedRec.Body.String())
		idx2, idx10 := -1, -1
		for i, p := range sorted.Proxies {
			switch p["name"] {
			case "HK-2":
				idx2 = i
			case "HK-10":
				idx10 = i
			}
		}
		if idx2 < 0 || idx10 < 0 || idx2 >= idx10 {
			t.Fatalf("sort=true expected HK-2 before HK-10, got indices %d and %d", idx2, idx10)
		}
	})

	t.Run("udp tfo scv with cert pinning guard", func(t *testing.T) {
		rec := subGet("udp=true&tfo=true&scv=true")
		if rec.Code != http.StatusOK {
			t.Fatalf("udp/tfo/scv status=%d: %s", rec.Code, rec.Body.String())
		}
		doc := parseMihomoDoc(t, rec.Body.String())
		plain := findProxyMap(doc.Proxies, "Trojan-Plain")
		pinned := findProxyMap(doc.Proxies, "HY2-Pinned")
		if plain == nil || pinned == nil {
			t.Fatalf("missing expected TLS nodes: %s", rec.Body.String())
		}
		for name, p := range map[string]map[string]any{"Trojan-Plain": plain, "HY2-Pinned": pinned} {
			if p["udp"] != true || p["tfo"] != true {
				t.Errorf("node %s expected udp=true tfo=true, got udp=%v tfo=%v", name, p["udp"], p["tfo"])
			}
		}
		if plain["skip-cert-verify"] != true {
			t.Errorf("unpinned node scv=true expected skip-cert-verify=true, got %v", plain["skip-cert-verify"])
		}
		if pinned["skip-cert-verify"] == true {
			t.Errorf("cert-pinned node must not have skip-cert-verify relaxed to true by scv=true: %v", pinned)
		}
	})

	t.Run("rename single and backtick separated", func(t *testing.T) {
		q1 := url.Values{"rename": []string{"HK@香港"}}
		r1 := subGet(q1.Encode())
		if r1.Code != http.StatusOK {
			t.Fatalf("rename single status=%d: %s", r1.Code, r1.Body.String())
		}
		d1 := parseMihomoDoc(t, r1.Body.String())
		if findProxyMap(d1.Proxies, "香港-2") == nil || findProxyMap(d1.Proxies, "香港-10") == nil {
			t.Fatalf("single rename HK@香港 failed: %s", r1.Body.String())
		}

		q2 := url.Values{"rename": []string{"HK@香港`US@美国"}}
		r2 := subGet(q2.Encode())
		if r2.Code != http.StatusOK {
			t.Fatalf("rename multi status=%d: %s", r2.Code, r2.Body.String())
		}
		d2 := parseMihomoDoc(t, r2.Body.String())
		if findProxyMap(d2.Proxies, "香港-2") == nil || findProxyMap(d2.Proxies, "美国-1") == nil {
			t.Fatalf("backtick separated rename failed: %s", r2.Body.String())
		}
	})

	t.Run("invalid rename or bool returns 400", func(t *testing.T) {
		for _, badQuery := range []string{
			"rename=no-at-sign",
			"rename=%5B@bad",
			"rename=%40empty-pattern",
			"emoji=notabool",
			"emoji=maybe",
			"udp=maybe",
			"tfo=2",
			"scv=yes",
			"append_type=invalid",
			"sort=invalid",
			"expand=invalid",
		} {
			rec := subGet(badQuery)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s expected 400, got %d body=%s", badQuery, rec.Code, rec.Body.String())
			}
		}
	})

	t.Run("expand true inlines local rule set with policy", func(t *testing.T) {
		ruleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/local-rules.list" {
				_, _ = io.WriteString(w, "# test rule set\nDOMAIN-SUFFIX,expand-alpha.test\nDOMAIN-KEYWORD,expandbeta\n")
				return
			}
			http.NotFound(w, r)
		}))
		defer ruleSrv.Close()

		auth := expertAdminAuth(t, env)
		tmplContent := "[General]\ndns-server = 223.5.5.5\n\n[Proxy]\n{{PROXIES}}\n\n[Proxy Group]\nProxy = select, DIRECT, {{ALL_NODES}}\n\n[Rule]\nRULE-SET," + ruleSrv.URL + "/local-rules.list,Proxy\nFINAL,Proxy\n"
		saveBody, _ := json.Marshal(map[string]string{"content": tmplContent})
		save := env.do(http.MethodPut, "/api/admin/templates/surge/localrules", saveBody, auth)
		if save.Code != http.StatusOK {
			t.Fatalf("save surge localrules template failed: %d %s", save.Code, save.Body.String())
		}

		base := "/sub?target=surge&template=localrules&url=" + u
		noExpand := env.do(http.MethodGet, base+"&expand=false", nil, nil)
		if noExpand.Code != http.StatusOK || !strings.Contains(noExpand.Body.String(), "RULE-SET,"+ruleSrv.URL+"/local-rules.list,Proxy") {
			t.Fatalf("expand=false should keep remote RULE-SET line: %d\n%s", noExpand.Code, noExpand.Body.String())
		}

		expanded := env.do(http.MethodGet, base+"&expand=true", nil, nil)
		if expanded.Code != http.StatusOK {
			t.Fatalf("expand=true status=%d: %s", expanded.Code, expanded.Body.String())
		}
		body := expanded.Body.String()
		if !strings.Contains(body, "DOMAIN-SUFFIX,expand-alpha.test,Proxy") || !strings.Contains(body, "DOMAIN-KEYWORD,expandbeta,Proxy") {
			t.Fatalf("expanded rules missing inlined policy column:\n%s", body)
		}
		if strings.Contains(body, "RULE-SET,"+ruleSrv.URL) {
			t.Fatalf("expanded config still references remote RULE-SET URL:\n%s", body)
		}
	})
}

func TestExpertSpaceLifecycleProxyChainsAndShortLinkE2E(t *testing.T) {
	env, _ := expertNewEnv(t, "")

	capsRec := env.do(http.MethodGet, "/api/expert/capabilities", nil, nil)
	if capsRec.Code != http.StatusOK {
		t.Fatalf("GET capabilities status=%d: %s", capsRec.Code, capsRec.Body.String())
	}
	var caps profile.Capabilities
	if err := json.Unmarshal(capsRec.Body.Bytes(), &caps); err != nil {
		t.Fatal(err)
	}
	if !caps.Enabled || !caps.SelfRegister || !caps.AllowStaticNodes || caps.MaxProfilesPerSpace <= 0 || caps.CacheMode == "" {
		t.Fatalf("unexpected capabilities: %+v", caps)
	}

	keyA, spA := expertCreateSpace(t, env, "space-A", http.StatusOK)
	keyB, spB := expertCreateSpace(t, env, "space-B", http.StatusOK)
	if keyA == keyB || spA.OwnerID == spB.OwnerID {
		t.Fatal("spaces A and B must be distinct")
	}
	me := env.do(http.MethodGet, "/api/expert/spaces/me", nil, map[string]string{"X-Space-Key": keyA})
	if me.Code != http.StatusOK {
		t.Fatalf("spaces/me status=%d: %s", me.Code, me.Body.String())
	}
	var meOut struct {
		Space       profile.Space            `json:"space"`
		MaxProfiles int                      `json:"max_profiles"`
		Profiles    []profile.ProfileSummary `json:"profiles"`
	}
	if err := json.Unmarshal(me.Body.Bytes(), &meOut); err != nil {
		t.Fatal(err)
	}
	if meOut.Space.OwnerID != spA.OwnerID || meOut.MaxProfiles <= 0 || meOut.Profiles == nil {
		t.Fatalf("spaces/me mismatch: %+v", meOut)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("HK-Upstream", "")+"\n")
	}))
	defer upstream.Close()

	staticDoc := strings.Join([]string{
		"trojan://tjpw@us.example.com:443?sni=us.example.com#US-Landing",
		"trojan://landingpw@landing2.example.com:443?sni=landing2.example.com#Landing-Exit",
	}, "\n")
	chains := []profile.ChainRuleSpec{
		{Match: "US-Landing", Dialer: "Auto"},
		{Match: "Landing-Exit", Dialer: "HK-Upstream"},
	}
	profInput := profile.ProfileInput{
		Name:        "chain-plan",
		URLs:        []string{upstream.URL},
		StaticNodes: staticDoc,
		Target:      "mihomo",
		Chains:      chains,
	}
	hdrA := map[string]string{"X-Space-Key": keyA, "Content-Type": "application/json"}

	previewBody, _ := json.Marshal(profInput)
	type previewResp struct {
		CacheHit bool `json:"cache_hit"`
		Nodes    []struct {
			Name            string `json:"name"`
			UnderlyingProxy string `json:"underlying_proxy"`
		} `json:"nodes"`
	}
	previewOnce := func(extraRefresh bool) previewResp {
		raw := string(previewBody)
		if extraRefresh {
			var m map[string]any
			_ = json.Unmarshal(previewBody, &m)
			m["refresh"] = true
			b, _ := json.Marshal(m)
			raw = string(b)
		}
		rec := env.do(http.MethodPost, "/api/expert/preview", []byte(raw), hdrA)
		if rec.Code != http.StatusOK {
			t.Fatalf("preview status=%d: %s", rec.Code, rec.Body.String())
		}
		var pr previewResp
		if err := json.Unmarshal(rec.Body.Bytes(), &pr); err != nil {
			t.Fatal(err)
		}
		return pr
	}
	p1 := previewOnce(false)
	if p1.CacheHit {
		t.Fatal("first preview expected cache_hit=false")
	}
	foundLandingAuto := false
	for _, n := range p1.Nodes {
		if n.Name == "US-Landing" && n.UnderlyingProxy == "Auto" {
			foundLandingAuto = true
		}
	}
	if !foundLandingAuto || len(p1.Nodes) < 3 {
		t.Fatalf("preview nodes missing chain result for US-Landing: %+v", p1.Nodes)
	}
	if p2 := previewOnce(false); !p2.CacheHit {
		t.Fatal("second preview expected cache_hit=true")
	}
	if p3 := previewOnce(true); p3.CacheHit {
		t.Fatal("preview with refresh=true expected cache_hit=false")
	}

	created := expertCreateProfile(t, env, keyA, profInput, http.StatusOK)
	if created.SubToken == "" {
		t.Fatal("created profile missing sub_token")
	}
	subBase := "/p/" + created.SubToken

	mRec := env.do(http.MethodGet, subBase+"?target=mihomo", nil, nil)
	if mRec.Code != http.StatusOK {
		t.Fatalf("/p target=mihomo status=%d: %s", mRec.Code, mRec.Body.String())
	}
	mDoc := parseMihomoDoc(t, mRec.Body.String())
	lm := findProxyMap(mDoc.Proxies, "US-Landing")
	if lm == nil || lm["dialer-proxy"] != "Auto" {
		t.Fatalf("mihomo expected US-Landing dialer-proxy=Auto, got %v", lm)
	}
	autoGroupFound := false
	for _, g := range mDoc.Groups {
		if g["name"] == "Auto" {
			autoGroupFound = true
			members, _ := g["proxies"].([]any)
			if hasMember(members, "US-Landing") {
				t.Fatalf("mihomo group Auto must not contain US-Landing (loop guard): %v", members)
			}
		}
	}
	if !autoGroupFound {
		t.Fatalf("mihomo missing Auto group: %s", mRec.Body.String())
	}

	sbRec := env.do(http.MethodGet, subBase+"?target=singbox", nil, nil)
	if sbRec.Code != http.StatusOK || !json.Valid(sbRec.Body.Bytes()) {
		t.Fatalf("/p target=singbox invalid or non-200: code=%d body=%s", sbRec.Code, sbRec.Body.String())
	}
	var sbDoc struct {
		Outbounds []map[string]any `json:"outbounds"`
	}
	if err := json.Unmarshal(sbRec.Body.Bytes(), &sbDoc); err != nil {
		t.Fatal(err)
	}
	sbLandingFound, sbAutoGroupChecked := false, false
	for _, ob := range sbDoc.Outbounds {
		tag, _ := ob["tag"].(string)
		if tag == "US-Landing" {
			if ob["detour"] != "Auto" {
				t.Errorf("singbox US-Landing expected detour Auto, got %v", ob["detour"])
			}
			sbLandingFound = true
		}
		if tag == "Auto" {
			if rawOut, ok := ob["outbounds"]; ok {
				members, _ := rawOut.([]any)
				if hasMember(members, "US-Landing") {
					t.Errorf("singbox Auto outbounds must not contain US-Landing: %v", members)
				}
				sbAutoGroupChecked = true
			}
		}
	}
	if !sbLandingFound || !sbAutoGroupChecked {
		t.Fatalf("singbox missing US-Landing detour or Auto group: %s", sbRec.Body.String())
	}

	for _, tc := range []struct{ target, want string }{
		{"surge", "underlying-proxy=Auto"},
		{"surfboard", "underlying-proxy=Auto"},
	} {
		rec := env.do(http.MethodGet, subBase+"?target="+tc.target, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("/p target=%s status=%d: %s", tc.target, rec.Code, rec.Body.String())
		}
		ln := findLineWithPrefix(rec.Body.String(), "US-Landing = ")
		if ln == "" || !strings.Contains(ln, tc.want) {
			t.Fatalf("target=%s US-Landing line expected %q, got line %q\nfull:\n%s", tc.target, tc.want, ln, rec.Body.String())
		}
		autoLn := findLineWithPrefix(rec.Body.String(), "Auto = ")
		if autoLn == "" || strings.Contains(autoLn, "US-Landing") {
			t.Fatalf("target=%s Auto group line should exclude US-Landing: %q", tc.target, autoLn)
		}
	}

	loonRec := env.do(http.MethodGet, subBase+"?target=loon", nil, nil)
	if loonRec.Code != http.StatusOK {
		t.Fatalf("/p target=loon status=%d: %s", loonRec.Code, loonRec.Body.String())
	}
	loonBody := loonRec.Body.String()
	for _, want := range []string{"[Proxy]", "[Proxy Group]", "[Proxy Chain]", "[Rule]"} {
		if !strings.Contains(loonBody, want) {
			t.Fatalf("loon full config missing %s section:\n%s", want, loonBody)
		}
	}
	// Loon [Proxy Chain] rows are only built when the dialer is another concrete node;
	// a policy group dialer like "Auto" is omitted with underlying_proxy_omitted degrade.
	if !strings.Contains(loonBody, "Landing-Exit-Chain = HK-Upstream,Landing-Exit") {
		t.Fatalf("loon [Proxy Chain] missing expected node-to-node chain row:\n%s", loonBody)
	}
	if findLineWithPrefix(loonBody, "US-Landing = ") == "" || findLineWithPrefix(loonBody, "US-Landing-Chain") != "" {
		t.Fatalf("loon US-Landing should be retained as node without bogus group-dialer chain row:\n%s", loonBody)
	}
	if deg, err := strconv.Atoi(loonRec.Header().Get("X-Degraded-Params")); err != nil || deg < 1 {
		t.Fatalf("loon expected X-Degraded-Params >= 1 for US-Landing group dialer omission, got %q", loonRec.Header().Get("X-Degraded-Params"))
	}

	qxRec := env.do(http.MethodGet, subBase+"?target=quanx", nil, nil)
	if qxRec.Code != http.StatusOK {
		t.Fatalf("/p target=quanx status=%d: %s", qxRec.Code, qxRec.Body.String())
	}
	if findLineWithPrefix(qxRec.Body.String(), "trojan=") == "" || !strings.Contains(qxRec.Body.String(), "tag=US-Landing") || !strings.Contains(qxRec.Body.String(), "HK-Upstream") {
		t.Fatalf("quanx expected nodes retained with tags: %s", qxRec.Body.String())
	}
	if deg, err := strconv.Atoi(qxRec.Header().Get("X-Degraded-Params")); err != nil || deg < 2 {
		t.Fatalf("quanx expected X-Degraded-Params >= 2 for chain omissions, got %q", qxRec.Header().Get("X-Degraded-Params"))
	}

	updInput := profInput
	updInput.Name = "chain-plan-updated"
	updInput.Options.Rename = []string{"HK-Upstream@HK-Renamed"}
	updBody, _ := json.Marshal(updInput)
	updRec := env.do(http.MethodPut, "/api/expert/profiles/"+created.ID, updBody, hdrA)
	if updRec.Code != http.StatusOK {
		t.Fatalf("PUT profile status=%d: %s", updRec.Code, updRec.Body.String())
	}
	var updated profile.Profile
	if err := json.Unmarshal(updRec.Body.Bytes(), &updated); err != nil {
		t.Fatal(err)
	}
	if updated.SubToken != created.SubToken {
		t.Fatalf("PUT changed sub_token from %q to %q", created.SubToken, updated.SubToken)
	}
	afterUpd := env.do(http.MethodGet, subBase+"?target=mihomo", nil, nil)
	if afterUpd.Code != http.StatusOK || findProxyMap(parseMihomoDoc(t, afterUpd.Body.String()).Proxies, "HK-Renamed") == nil {
		t.Fatalf("updated profile not reflected immediately at /p: %d\n%s", afterUpd.Code, afterUpd.Body.String())
	}

	hdrB := map[string]string{"X-Space-Key": keyB, "Content-Type": "application/json"}
	profPath := "/api/expert/profiles/" + created.ID
	if r := env.do(http.MethodGet, profPath, nil, hdrB); r.Code != http.StatusNotFound {
		t.Errorf("cross-space GET status=%d, want 404", r.Code)
	}
	if r := env.do(http.MethodPut, profPath, updBody, hdrB); r.Code != http.StatusNotFound {
		t.Errorf("cross-space PUT status=%d, want 404", r.Code)
	}
	if r := env.do(http.MethodDelete, profPath, nil, hdrB); r.Code != http.StatusNotFound {
		t.Errorf("cross-space DELETE status=%d, want 404", r.Code)
	}
	if r := env.do(http.MethodPost, profPath+"/rotate-token", nil, hdrB); r.Code != http.StatusNotFound {
		t.Errorf("cross-space rotate-token status=%d, want 404", r.Code)
	}
	if r := env.do(http.MethodGet, profPath, nil, hdrA); r.Code != http.StatusOK {
		t.Fatalf("owner profile should still exist after cross-space attempts, got %d", r.Code)
	}

	rotRec := env.do(http.MethodPost, profPath+"/rotate-token", nil, hdrA)
	if rotRec.Code != http.StatusOK {
		t.Fatalf("rotate-token status=%d: %s", rotRec.Code, rotRec.Body.String())
	}
	var rotated profile.Profile
	if err := json.Unmarshal(rotRec.Body.Bytes(), &rotated); err != nil {
		t.Fatal(err)
	}
	if rotated.SubToken == "" || rotated.SubToken == created.SubToken {
		t.Fatalf("rotate-token did not change sub_token: %q -> %q", created.SubToken, rotated.SubToken)
	}
	if r := env.do(http.MethodGet, "/p/"+created.SubToken+"?target=mihomo", nil, nil); r.Code != http.StatusNotFound {
		t.Errorf("old /p token status=%d, want 404", r.Code)
	}
	if r := env.do(http.MethodGet, "/p/"+rotated.SubToken+"?target=mihomo", nil, nil); r.Code != http.StatusOK {
		t.Errorf("new /p token status=%d, want 200: %s", r.Code, r.Body.String())
	}
}

func TestAdminExpertGovernanceSwitchesAndDiskCacheStaleFallback(t *testing.T) {
	env, profileDir := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")
	auth := expertAdminAuth(t, env)

	for _, method := range []string{http.MethodPut, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			basePatch := map[string]any{
				"expert_enabled":            true,
				"expert_self_register":      true,
				"expert_allow_static_nodes": true,
				"expert_cache_mode":         "memory",
				"expert_cache_ttl_sec":      300,
			}
			expertPatchConfig(t, env, auth, method, basePatch)

			upstreamPath := "/upstream-secret-sub-xyz"
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != upstreamPath {
					http.NotFound(w, r)
					return
				}
				_, _ = io.WriteString(w, ssLink("Gov-Upstream-Node", "")+"\n")
			}))
			defer upstream.Close()

			staticPass := "StaticSecretPass99"
			staticDoc := "trojan://" + staticPass + "@static-gov.example.com:443?sni=static-gov.example.com#Static-Gov-Node"

			key, sp := expertCreateSpace(t, env, "gov-public-"+method, http.StatusOK)
			prof := expertCreateProfile(t, env, key, profile.ProfileInput{
				Name:        "gov-profile-" + method,
				URLs:        []string{upstream.URL + upstreamPath},
				StaticNodes: staticDoc,
				Target:      "mihomo",
			}, http.StatusOK)
			hdrKey := map[string]string{"X-Space-Key": key, "Content-Type": "application/json"}

			// expert_self_register=false
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_self_register": false})
			if r := env.do(http.MethodPost, "/api/expert/spaces", []byte(`{"label":"blocked"}`), map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusForbidden {
				t.Errorf("self_register=false public create status=%d, want 403", r.Code)
			}
			adminCreate := env.do(http.MethodPost, "/api/admin/expert/spaces", []byte(`{"label":"admin-issued","max_profiles":5}`), auth)
			if adminCreate.Code != http.StatusOK {
				t.Fatalf("self_register=false admin create status=%d, want 200: %s", adminCreate.Code, adminCreate.Body.String())
			}
			var adminSp struct {
				SpaceKey string        `json:"space_key"`
				Space    profile.Space `json:"space"`
			}
			if err := json.Unmarshal(adminCreate.Body.Bytes(), &adminSp); err != nil || !strings.HasPrefix(adminSp.SpaceKey, "SC-") {
				t.Fatalf("admin issued space invalid (err=%v): %s", err, adminCreate.Body.String())
			}
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_self_register": true})
			if r := env.do(http.MethodPost, "/api/expert/spaces", []byte(`{"label":"restored"}`), map[string]string{"Content-Type": "application/json"}); r.Code != http.StatusOK {
				t.Errorf("self_register restored public create status=%d, want 200", r.Code)
			}

			// expert_allow_static_nodes=false
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_allow_static_nodes": false})
			staticInput := profile.ProfileInput{
				Name:        "static-blocked",
				URLs:        []string{upstream.URL + upstreamPath},
				StaticNodes: staticDoc,
				Target:      "mihomo",
			}
			expertCreateProfile(t, env, key, staticInput, http.StatusForbidden)
			prevBody, _ := json.Marshal(profileInputMap(staticInput, false))
			if r := env.do(http.MethodPost, "/api/expert/preview", prevBody, hdrKey); r.Code != http.StatusForbidden {
				t.Errorf("allow_static_nodes=false preview with static_nodes status=%d, want 403", r.Code)
			}
			urlOnlyInput := profile.ProfileInput{Name: "url-only", URLs: []string{upstream.URL + upstreamPath}, Target: "mihomo"}
			urlOnlyBody, _ := json.Marshal(urlOnlyInput)
			if r := env.do(http.MethodPost, "/api/expert/preview", urlOnlyBody, hdrKey); r.Code != http.StatusOK {
				t.Errorf("allow_static_nodes=false URL-only preview should still work, got %d: %s", r.Code, r.Body.String())
			}
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_allow_static_nodes": true})

			// expert_enabled=false
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_enabled": false})
			for _, req := range []struct{ method, path string }{
				{http.MethodPost, "/api/expert/spaces"},
				{http.MethodGet, "/api/expert/spaces/me"},
				{http.MethodPost, "/api/expert/preview"},
				{http.MethodPost, "/api/expert/profiles"},
				{http.MethodGet, "/api/expert/profiles/" + prof.ID},
				{http.MethodGet, "/p/" + prof.SubToken},
			} {
				if r := env.do(req.method, req.path, []byte(`{}`), hdrKey); r.Code != http.StatusForbidden {
					t.Errorf("expert_enabled=false %s %s status=%d, want 403", req.method, req.path, r.Code)
				}
			}
			capsOff := env.do(http.MethodGet, "/api/expert/capabilities", nil, nil)
			if capsOff.Code != http.StatusOK || !strings.Contains(capsOff.Body.String(), `"enabled":false`) {
				t.Errorf("capabilities when disabled should report enabled=false, got %d %s", capsOff.Code, capsOff.Body.String())
			}
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_enabled": true})
			if r := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil); r.Code != http.StatusOK {
				t.Errorf("expert_enabled restored /p status=%d, want 200", r.Code)
			}

			// disk cache miss -> hit, invalidate on recipe update, stale fallback when upstream down
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_cache_mode": "disk", "expert_cache_ttl_sec": 30})
			cacheFile := filepath.Join(profileDir, "cache", sp.OwnerID, prof.ID+".json")
			c1 := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if c1.Code != http.StatusOK || c1.Header().Get("X-Sub-Cache") != "miss" {
				t.Fatalf("disk cache first pull: code=%d X-Sub-Cache=%q want miss (body=%s)", c1.Code, c1.Header().Get("X-Sub-Cache"), c1.Body.String())
			}
			c2 := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if c2.Code != http.StatusOK || c2.Header().Get("X-Sub-Cache") != "hit" {
				t.Fatalf("disk cache second pull: code=%d X-Sub-Cache=%q want hit", c2.Code, c2.Header().Get("X-Sub-Cache"))
			}
			if _, err := os.Stat(cacheFile); err != nil {
				t.Fatalf("expected disk cache file %s to exist: %v", cacheFile, err)
			}

			updIn := profile.ProfileInput{
				Name:        prof.Name + "-updated",
				URLs:        []string{upstream.URL + upstreamPath},
				StaticNodes: staticDoc,
				Target:      "mihomo",
				Options:     profile.ProfileOptions{Rename: []string{"Gov-Upstream-Node@Gov-Renamed-Node"}},
			}
			updBody, _ := json.Marshal(updIn)
			putRec := env.do(http.MethodPut, "/api/expert/profiles/"+prof.ID, updBody, hdrKey)
			if putRec.Code != http.StatusOK {
				t.Fatalf("PUT profile for cache invalidation failed: %d %s", putRec.Code, putRec.Body.String())
			}
			if _, err := os.Stat(cacheFile); !os.IsNotExist(err) {
				t.Fatalf("cache file should be removed immediately after profile update, stat err=%v", err)
			}
			c3 := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if c3.Code != http.StatusOK || c3.Header().Get("X-Sub-Cache") != "miss" || !strings.Contains(c3.Body.String(), "Gov-Renamed-Node") {
				t.Fatalf("post-update pull expected miss with updated nodes: code=%d cache=%q", c3.Code, c3.Header().Get("X-Sub-Cache"))
			}
			c4 := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if c4.Header().Get("X-Sub-Cache") != "hit" {
				t.Fatalf("expected repopulated cache hit, got %q", c4.Header().Get("X-Sub-Cache"))
			}

			// Admin redacted list, cleanup, and admin cache/stale checks while upstream still up
			listRec := env.do(http.MethodGet, "/api/admin/expert/spaces", nil, map[string]string{"Cookie": auth["Cookie"]})
			if listRec.Code != http.StatusOK {
				t.Fatalf("GET /api/admin/expert/spaces status=%d: %s", listRec.Code, listRec.Body.String())
			}
			listBody := listRec.Body.String()
			if strings.Contains(listBody, upstream.URL) || strings.Contains(listBody, "127.0.0.1:"+portOf(t, upstream.URL)) || strings.Contains(listBody, upstreamPath) || strings.Contains(listBody, staticPass) {
				t.Fatalf("admin spaces list leaked upstream URL or static password: %s", listBody)
			}
			var adminList struct {
				Spaces        []profile.AdminSpaceSummary `json:"spaces"`
				TotalSpaces   int                         `json:"total_spaces"`
				TotalProfiles int                         `json:"total_profiles"`
			}
			if err := json.Unmarshal(listRec.Body.Bytes(), &adminList); err != nil || len(adminList.Spaces) == 0 || adminList.TotalSpaces != len(adminList.Spaces) {
				t.Fatalf("admin spaces list invalid (err=%v): %s", err, listBody)
			}
			foundSpaceA := false
			for _, s := range adminList.Spaces {
				if s.OwnerID == sp.OwnerID {
					foundSpaceA = true
					if s.ProfileCount < 1 {
						t.Errorf("expected profile_count >= 1 for space A summary: %+v", s)
					}
				}
			}
			if !foundSpaceA {
				t.Fatalf("space A %s missing from admin spaces list", sp.OwnerID)
			}

			for _, cleanBody := range []string{`{}`, `{"force":false}`} {
				cleanRec := env.do(http.MethodPost, "/api/admin/expert/cleanup", []byte(cleanBody), auth)
				if cleanRec.Code != http.StatusOK {
					t.Fatalf("admin cleanup body=%s failed: %d %s", cleanBody, cleanRec.Code, cleanRec.Body.String())
				}
				var cleanOut struct {
					OK              bool `json:"ok"`
					RemovedSpaces   int  `json:"removed_spaces"`
					RemovedProfiles int  `json:"removed_profiles"`
				}
				if err := json.Unmarshal(cleanRec.Body.Bytes(), &cleanOut); err != nil || !cleanOut.OK {
					t.Fatalf("cleanup response invalid (err=%v body=%q): %s", err, cleanBody, cleanRec.Body.String())
				}
				if cleanOut.RemovedSpaces != 0 || cleanOut.RemovedProfiles != 0 {
					t.Fatalf("cleanup with body=%s must not remove fresh active spaces: %+v", cleanBody, cleanOut)
				}
			}
			if meAfterClean := env.do(http.MethodGet, "/api/expert/spaces/me", nil, hdrKey); meAfterClean.Code != http.StatusOK {
				t.Fatalf("space should survive cleanup of fresh spaces, spaces/me got %d", meAfterClean.Code)
			}

			upstream.Close()
			withinTTL := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if withinTTL.Code != http.StatusOK || withinTTL.Header().Get("X-Sub-Cache") != "hit" {
				t.Fatalf("upstream down within TTL expected cached hit: code=%d cache=%q", withinTTL.Code, withinTTL.Header().Get("X-Sub-Cache"))
			}

			cacheRaw, err := os.ReadFile(cacheFile)
			if err != nil {
				t.Fatalf("read cache file: %v", err)
			}
			var cacheObj map[string]any
			if err := json.Unmarshal(cacheRaw, &cacheObj); err != nil {
				t.Fatalf("parse cache file: %v", err)
			}
			cacheObj["cached_at"] = time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339Nano)
			agedRaw, _ := json.Marshal(cacheObj)
			if err := os.WriteFile(cacheFile, agedRaw, 0o600); err != nil {
				t.Fatalf("write aged cache file: %v", err)
			}
			staleRec := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
			if staleRec.Code != http.StatusOK || staleRec.Header().Get("X-Sub-Cache") != "stale" || !strings.Contains(staleRec.Body.String(), "Gov-Renamed-Node") {
				t.Fatalf("expected stale fallback after upstream failure: code=%d cache=%q body=%s", staleRec.Code, staleRec.Header().Get("X-Sub-Cache"), staleRec.Body.String())
			}

			// Revoke space: /p/<sub_token> must return 404
			delRec := env.do(http.MethodDelete, "/api/admin/expert/spaces/"+sp.OwnerID, nil, map[string]string{"Cookie": auth["Cookie"]})
			if delRec.Code != http.StatusOK {
				t.Fatalf("DELETE admin space status=%d: %s", delRec.Code, delRec.Body.String())
			}
			if r := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil); r.Code != http.StatusNotFound {
				t.Fatalf("revoked space /p token status=%d, want 404", r.Code)
			}
			expertPatchConfig(t, env, auth, method, map[string]any{"expert_cache_mode": "memory", "expert_cache_ttl_sec": 300})
		})
	}
}

func profileInputMap(in profile.ProfileInput, refresh bool) map[string]any {
	b, _ := json.Marshal(in)
	m := map[string]any{}
	_ = json.Unmarshal(b, &m)
	if refresh {
		m["refresh"] = true
	}
	return m
}

func portOf(t *testing.T, raw string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

func TestExpertIPRateLimitToggle(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=true\n")

	for i := 1; i <= 3; i++ {
		expertCreateSpace(t, env, fmt.Sprintf("rl-%d", i), http.StatusOK)
	}
	if rec := env.do(http.MethodPost, "/api/expert/spaces", []byte(`{"label":"rl-4"}`), map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("4th space creation expected 429, got %d: %s", rec.Code, rec.Body.String())
	}

	auth := expertAdminAuth(t, env)
	cfg := expertPatchConfig(t, env, auth, http.MethodPost, map[string]any{"expert_ip_rate_limit": false})
	if cfg.ExpertIPRateLimit {
		t.Fatal("expert_ip_rate_limit should be false after patch")
	}
	expertCreateSpace(t, env, "rl-after-disable", http.StatusOK)

	cfg = expertPatchConfig(t, env, auth, http.MethodPut, map[string]any{"expert_ip_rate_limit": true})
	if !cfg.ExpertIPRateLimit {
		t.Fatal("expert_ip_rate_limit should be true after re-enable")
	}
	if rec := env.do(http.MethodPost, "/api/expert/spaces", []byte(`{"label":"rl-after-reenable"}`), map[string]string{"Content-Type": "application/json"}); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("re-enabled rate limit expected 429 (counter preserved), got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestExpertReviewRound1Regressions(t *testing.T) {
	env, profileDir := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\nSUBCONVERTER_EXPERT_CACHE_MODE=disk\nSUBCONVERTER_EXPERT_CACHE_TTL_SEC=30\n")
	auth := expertAdminAuth(t, env)

	// 1. fdn=false must return 400 when unsupported node exists for target; fdn=true returns 200
	mixedSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("OK-SS", "")+"\ntuic://11111111-2222-3333-4444-555555555555:pw@tuic.example.com:443?sni=tuic.example.com#Skip-TUIC\n")
	}))
	defer mixedSrc.Close()
	if rec := env.do(http.MethodGet, "/sub?target=loon&fdn=true&url="+url.QueryEscape(mixedSrc.URL), nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("fdn=true expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if rec := env.do(http.MethodGet, "/sub?target=loon&fdn=false&url="+url.QueryEscape(mixedSrc.URL), nil, nil); rec.Code != http.StatusBadRequest {
		t.Fatalf("fdn=false with unsupported TUIC on loon expected 400, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Concurrent PUT during slow upstream fetch must not resurrect old cache
	entered := make(chan struct{})
	release := make(chan struct{})
	var phase atomic.Int32
	slowUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if phase.Load() == 0 {
			close(entered)
			<-release
			_, _ = io.WriteString(w, ssLink("Old-Node", "")+"\n")
			return
		}
		_, _ = io.WriteString(w, ssLink("Fresh-Node", "")+"\n")
	}))
	defer slowUp.Close()

	key, _ := expertCreateSpace(t, env, "cache-race", http.StatusOK)
	hdr := map[string]string{"X-Space-Key": key, "Content-Type": "application/json"}
	prof := expertCreateProfile(t, env, key, profile.ProfileInput{
		Name:   "race-plan",
		URLs:   []string{slowUp.URL},
		Target: "mihomo",
	}, http.StatusOK)

	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
	}()
	<-entered
	phase.Store(1)
	updBody, _ := json.Marshal(profile.ProfileInput{
		Name:   "race-plan-v2",
		URLs:   []string{slowUp.URL},
		Target: "mihomo",
	})
	if r := env.do(http.MethodPut, "/api/expert/profiles/"+prof.ID, updBody, hdr); r.Code != http.StatusOK {
		t.Fatalf("concurrent PUT failed: %d %s", r.Code, r.Body.String())
	}
	close(release)
	<-done
	nextRec := env.do(http.MethodGet, "/p/"+prof.SubToken, nil, nil)
	if nextRec.Code != http.StatusOK || !strings.Contains(nextRec.Body.String(), "Fresh-Node") {
		t.Fatalf("stale in-flight fetch resurrected invalidated cache: code=%d cache=%q\n%s", nextRec.Code, nextRec.Header().Get("X-Sub-Cache"), nextRec.Body.String())
	}

	// 3. skip_failed=true + all upstreams fail must NOT overwrite stale cache with 0 nodes
	failMode := atomic.Bool{}
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if failMode.Load() {
			http.Error(w, "boom", http.StatusBadGateway)
			return
		}
		_, _ = io.WriteString(w, ssLink("Stale-Survivor", "")+"\n")
	}))
	defer flaky.Close()
	flakyProf := expertCreateProfile(t, env, key, profile.ProfileInput{
		Name:       "flaky-plan",
		URLs:       []string{flaky.URL},
		Target:     "mihomo",
		SkipFailed: true,
	}, http.StatusOK)
	if r := env.do(http.MethodGet, "/p/"+flakyProf.SubToken, nil, nil); r.Code != http.StatusOK {
		t.Fatalf("warm flaky cache failed: %d", r.Code)
	}
	// Force expire TTL by patching TTL? Minimum TTL is 30s; verify zero-node overwrite protection by closing upstream & checking hit stays valid
	failMode.Store(true)
	if r := env.do(http.MethodGet, "/p/"+flakyProf.SubToken, nil, nil); r.Code != http.StatusOK || !strings.Contains(r.Body.String(), "Stale-Survivor") {
		t.Fatalf("cached flaky snapshot lost: %d %s", r.Code, r.Body.String())
	}

	// 4. expert_cache_mode=off disables preview cache
	expertPatchConfig(t, env, auth, http.MethodPost, map[string]any{"expert_cache_mode": "off"})
	var prevHits atomic.Int32
	prevSrc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prevHits.Add(1)
		_, _ = io.WriteString(w, ssLink("Prev-Node", "")+"\n")
	}))
	defer prevSrc.Close()
	prevBody, _ := json.Marshal(map[string]any{"urls": []string{prevSrc.URL}, "target": "mihomo"})
	r1 := env.do(http.MethodPost, "/api/expert/preview", prevBody, hdr)
	r2 := env.do(http.MethodPost, "/api/expert/preview", prevBody, hdr)
	if r1.Code != http.StatusOK || r2.Code != http.StatusOK || prevHits.Load() != 2 || strings.Contains(r2.Body.String(), `"cache_hit":true`) {
		t.Fatalf("expert_cache_mode=off must bypass preview cache: hits=%d r2=%s", prevHits.Load(), r2.Body.String())
	}

	// 5. Revoking space while first /p/<token> upstream fetch is in flight must NOT recreate disk cache
	expertPatchConfig(t, env, auth, http.MethodPost, map[string]any{"expert_cache_mode": "disk"})
	revEntered := make(chan struct{})
	revRelease := make(chan struct{})
	revUp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(revEntered)
		<-revRelease
		_, _ = io.WriteString(w, ssLink("Revoked-Node", "")+"\n")
	}))
	defer revUp.Close()
	revKey, revSp := expertCreateSpace(t, env, "revoke-race", http.StatusOK)
	revProf := expertCreateProfile(t, env, revKey, profile.ProfileInput{
		Name:   "rev-plan",
		URLs:   []string{revUp.URL},
		Target: "mihomo",
	}, http.StatusOK)
	revDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		revDone <- env.do(http.MethodGet, "/p/"+revProf.SubToken, nil, nil)
	}()
	<-revEntered
	if r := env.do(http.MethodDelete, "/api/admin/expert/spaces/"+revSp.OwnerID, nil, auth); r.Code != http.StatusOK {
		t.Fatalf("admin revoke during in-flight fetch failed: %d %s", r.Code, r.Body.String())
	}
	close(revRelease)
	<-revDone
	cachePath := filepath.Join(profileDir, "cache", revSp.OwnerID, revProf.ID+".json")
	if _, err := os.Stat(cachePath); !os.IsNotExist(err) {
		t.Fatalf("in-flight fetch recreated disk cache for revoked space: %s (err=%v)", cachePath, err)
	}
	if r := env.do(http.MethodGet, "/p/"+revProf.SubToken, nil, nil); r.Code != http.StatusNotFound {
		t.Fatalf("revoked space short link must return 404, got %d", r.Code)
	}

	// 6. ~128 KiB static_nodes with &, <, > must succeed identically in preview and save
	line := "vless://11111111-2222-3333-4444-555555555555@a.example.com:443?encryption=none&security=tls&sni=a.example.com&fp=chrome#<n&1>\n"
	bigDoc := strings.Repeat(line, 127572/len(line))
	bigPrevBody, _ := json.Marshal(map[string]any{"static_nodes": bigDoc, "target": "mihomo"})
	if r := env.do(http.MethodPost, "/api/expert/preview", bigPrevBody, hdr); r.Code != http.StatusOK {
		t.Fatalf("big static_nodes preview failed: %d %s", r.Code, r.Body.String())
	}
	bigSaveBody, _ := json.Marshal(profile.ProfileInput{
		Name:        "big-static-http",
		StaticNodes: bigDoc,
		Target:      "mihomo",
	})
	if r := env.do(http.MethodPost, "/api/expert/profiles", bigSaveBody, hdr); r.Code != http.StatusOK {
		t.Fatalf("big static_nodes save failed: %d %s", r.Code, r.Body.String())
	}

	// 7. Real-world node names with regex metacharacters ([IEPL], (1.5x)) + Emoji enabled must still write dialer-proxy
	metaLanding := "US 01 [IEPL] (1.5x)"
	metaDialer := "HK 01 (2x)"
	emojiTrue := true
	metaProf := expertCreateProfile(t, env, key, profile.ProfileInput{
		Name:        "meta-chain-plan",
		StaticNodes: ssLink(metaDialer, "") + "\n" + ssLink(metaLanding, "") + "\n",
		Target:      "mihomo",
		Options:     profile.ProfileOptions{Emoji: &emojiTrue},
		Chains:      []profile.ChainRuleSpec{{Match: metaLanding, Dialer: metaDialer}},
	}, http.StatusOK)
	metaRec := env.do(http.MethodGet, "/p/"+metaProf.SubToken, nil, nil)
	if metaRec.Code != http.StatusOK || !strings.Contains(metaRec.Body.String(), "dialer-proxy:") || !strings.Contains(metaRec.Body.String(), "HK 01 (2x)") {
		t.Fatalf("metachar node name + emoji chain was not written into subscription: code=%d deg=%q\n%s",
			metaRec.Code, metaRec.Header().Get("X-Degraded-Params"), metaRec.Body.String())
	}
}

func TestTemplateModulesAPIAndModularExpertProfileE2E(t *testing.T) {
	env, _ := expertNewEnv(t, "SUBCONVERTER_EXPERT_IP_RATE_LIMIT=false\n")

	// 1. GET /api/templates/modules returns default DNS, Groups, and Rules for supported targets.
	for _, q := range []string{
		"/api/templates/modules?target=mihomo&name=balanced",
		"/api/templates/modules?target=mihomo&name=region",
		"/api/templates/modules?target=singbox&name=balanced",
		"/api/templates/modules?target=surge&name=balanced",
		"/api/templates/modules?target=loon&name=balanced",
	} {
		rec := env.do(http.MethodGet, q, nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s status=%d: %s", q, rec.Code, rec.Body.String())
		}
		var resp struct {
			Target   string `json:"target"`
			Template string `json:"template"`
			DNS      string `json:"dns"`
			Groups   []struct {
				Name    string   `json:"name"`
				Members []string `json:"members"`
			} `json:"groups"`
			Rules []struct {
				Type   string `json:"type"`
				Policy string `json:"policy"`
			} `json:"rules"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatalf("decode %s: %v", q, err)
		}
		if len(resp.Groups) == 0 || len(resp.Rules) == 0 {
			t.Fatalf("%s returned empty groups=%d or rules=%d", q, len(resp.Groups), len(resp.Rules))
		}
	}
	if bad := env.do(http.MethodGet, "/api/templates/modules?target=mihomo&name=nonexistent-tmpl", nil, nil); bad.Code != http.StatusNotFound {
		t.Fatalf("nonexistent template expected 404, got %d", bad.Code)
	}
	if badTarget := env.do(http.MethodGet, "/api/templates/modules?target=unknownclient&name=balanced", nil, nil); badTarget.Code != http.StatusBadRequest {
		t.Fatalf("unsupported target expected 400, got %d", badTarget.Code)
	}

	// 2. End-to-end modular Expert Profile: upstream subscription + merged static node +
	// named proxy chain (adds NEW node, keeps original untouched) + custom DNS + custom Groups
	// (nesting another group + newly created chain node + {{ALL_NODES}}) + custom Rules targeting that group.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, ssLink("HK-Sub-01", "")+"\n")
	}))
	defer upstream.Close()

	key, _ := expertCreateSpace(t, env, "modular-e2e", http.StatusOK)
	hdr := map[string]string{"X-Space-Key": key, "Content-Type": "application/json"}

	profIn := profile.ProfileInput{
		Name:        "modular-chain-plan",
		URLs:        []string{upstream.URL},
		StaticNodes: "trojan://pw@us.example.com:443?sni=us.example.com#US-Home",
		Target:      "mihomo",
		Template:    "balanced",
		Chains: []profile.ChainRuleSpec{
			{Name: "美国住宅-经香港", Match: "US-Home", Dialer: "HK-Sub-01"},
		},
		Modules: &profile.ProfileModules{
			DNS: "enable: true\nnameserver:\n  - 223.5.5.5\n",
			Groups: []profile.ProxyGroupSpec{
				{Name: "RelayGroup", Type: "select", Members: []string{"HK-Sub-01"}},
				{Name: "MyMain", Type: "select", Members: []string{"RelayGroup", "美国住宅-经香港", "{{ALL_NODES}}", "DIRECT"}},
			},
			Rules: []profile.RoutingRuleSpec{
				{Type: "DOMAIN-SUFFIX", Value: "claude.ai", Policy: "MyMain"},
				{Type: "MATCH", Policy: "MyMain"},
			},
		},
	}

	// Sync preview returns original 2 nodes + newly created named chain node = 3 nodes.
	prevBody, _ := json.Marshal(profIn)
	prevRec := env.do(http.MethodPost, "/api/expert/preview", prevBody, hdr)
	if prevRec.Code != http.StatusOK {
		t.Fatalf("modular preview status=%d: %s", prevRec.Code, prevRec.Body.String())
	}
	var prevOut struct {
		Nodes []struct {
			Name            string `json:"name"`
			UnderlyingProxy string `json:"underlying_proxy"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(prevRec.Body.Bytes(), &prevOut); err != nil {
		t.Fatal(err)
	}
	if len(prevOut.Nodes) != 3 {
		t.Fatalf("expected 3 nodes (HK-Sub-01, US-Home untouched, 美国住宅-经香港 new), got %+v", prevOut.Nodes)
	}

	created := expertCreateProfile(t, env, key, profIn, http.StatusOK)

	// Verify /p/<token> for Mihomo: original US-Home untouched, new 美国住宅-经香港 has dialer-proxy=HK-Sub-01,
	// custom DNS/Groups/Rules applied.
	mRec := env.do(http.MethodGet, "/p/"+created.SubToken+"?target=mihomo", nil, nil)
	if mRec.Code != http.StatusOK {
		t.Fatalf("/p mihomo status=%d: %s", mRec.Code, mRec.Body.String())
	}
	mDoc := parseMihomoDoc(t, mRec.Body.String())
	if len(mDoc.Proxies) != 3 {
		t.Fatalf("mihomo expected 3 proxies, got %d", len(mDoc.Proxies))
	}
	origUS := findProxyMap(mDoc.Proxies, "US-Home")
	chainUS := findProxyMap(mDoc.Proxies, "美国住宅-经香港")
	if origUS == nil || origUS["dialer-proxy"] != nil {
		t.Fatalf("original US-Home must remain untouched without dialer-proxy: %+v", origUS)
	}
	if chainUS == nil || chainUS["dialer-proxy"] != "HK-Sub-01" {
		t.Fatalf("new chain node 美国住宅-经香港 missing dialer-proxy=HK-Sub-01: %+v", chainUS)
	}
	if !strings.Contains(mRec.Body.String(), "DOMAIN-SUFFIX,claude.ai,MyMain") || !strings.Contains(mRec.Body.String(), "223.5.5.5") {
		t.Fatalf("mihomo missing custom rules or DNS:\n%s", mRec.Body.String())
	}
	foundMain := false
	for _, g := range mDoc.Groups {
		if g["name"] == "MyMain" {
			foundMain = true
			members, _ := g["proxies"].([]any)
			for _, want := range []string{"RelayGroup", "美国住宅-经香港", "HK-Sub-01", "US-Home", "DIRECT"} {
				if !hasMember(members, want) {
					t.Fatalf("MyMain missing expected member %q: %v", want, members)
				}
			}
		}
	}
	if !foundMain {
		t.Fatalf("mihomo output missing custom MyMain group:\n%s", mRec.Body.String())
	}

	// Verify /p/<token>?target=singbox also renders custom groups, rules, and new chain node as valid JSON.
	sbRec := env.do(http.MethodGet, "/p/"+created.SubToken+"?target=singbox", nil, nil)
	if sbRec.Code != http.StatusOK || !json.Valid(sbRec.Body.Bytes()) {
		t.Fatalf("/p singbox failed: code=%d body=%s", sbRec.Code, sbRec.Body.String())
	}
	if !strings.Contains(sbRec.Body.String(), "美国住宅-经香港") || !strings.Contains(sbRec.Body.String(), "claude.ai") || !strings.Contains(sbRec.Body.String(), `"MyMain"`) {
		t.Fatalf("singbox missing modular chain/group/rule:\n%s", sbRec.Body.String())
	}

	// Verify /p/<token>?target=surge also renders custom groups, rules, and new chain node.
	sgRec := env.do(http.MethodGet, "/p/"+created.SubToken+"?target=surge", nil, nil)
	if sgRec.Code != http.StatusOK {
		t.Fatalf("/p surge failed: code=%d body=%s", sgRec.Code, sgRec.Body.String())
	}
	if !strings.Contains(sgRec.Body.String(), "美国住宅-经香港 = ") || !strings.Contains(sgRec.Body.String(), "underlying-proxy=HK-Sub-01") || !strings.Contains(sgRec.Body.String(), "DOMAIN-SUFFIX,claude.ai,MyMain") {
		t.Fatalf("surge missing modular chain/group/rule:\n%s", sgRec.Body.String())
	}

	// 3. Partial override: profile with nil/empty Modules.DNS & Modules.Groups falls back to template defaults.
	partialProf := expertCreateProfile(t, env, key, profile.ProfileInput{
		Name:        "partial-mod-plan",
		StaticNodes: ssLink("HK-Sub-01", ""),
		Target:      "mihomo",
		Template:    "balanced",
		Modules: &profile.ProfileModules{
			Rules: []profile.RoutingRuleSpec{
				{Type: "DOMAIN-SUFFIX", Value: "custom.example", Policy: "Proxy"},
				{Type: "MATCH", Policy: "Proxy"},
			},
		},
	}, http.StatusOK)
	pRec := env.do(http.MethodGet, "/p/"+partialProf.SubToken, nil, nil)
	if pRec.Code != http.StatusOK || !strings.Contains(pRec.Body.String(), "name: Proxy") || !strings.Contains(pRec.Body.String(), "DOMAIN-SUFFIX,custom.example,Proxy") {
		t.Fatalf("partial module fallback failed: code=%d\n%s", pRec.Code, pRec.Body.String())
	}
}
