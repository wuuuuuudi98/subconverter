package emit

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subconverter/internal/model"
)

func TestWriteYAMLScalarSpecialRunesRoundTrip(t *testing.T) {
	inputs := []string{
		"plain-name",
		"nel\u0085end",
		"sep\u2028next",
		"para\u2029next",
		"bom\ufeffinside",
		"all\u0085\u2028\u2029\ufeffmix",
		"prefix-\u0080-\u009f-end",
		"normal chinese 节点",
	}
	for _, s := range inputs {
		var b strings.Builder
		writeYAMLScalar(&b, s)
		if !strings.Contains(b.String(), `\`) {
			if s == "plain-name" || s == "normal chinese 节点" {
				continue
			}
			t.Fatalf("expected quoted escape for %q, got %s", s, b.String())
		}
		var decoded string
		if err := yaml.Unmarshal([]byte(b.String()), &decoded); err != nil {
			t.Fatalf("yaml.Unmarshal failed for %s: %v", b.String(), err)
		}
		if decoded != s {
			t.Fatalf("round trip mismatch: got %q want %q (yaml=%s)", decoded, s, b.String())
		}
	}
}

func TestYAMLKeysAndCredentialsSpecialRunes(t *testing.T) {
	var b strings.Builder
	w := yW{out: &b, ind: 0}
	w.s("key\u2028with\u0085separators", "val\ufeffue\u2029")
	w.smap("map", map[string]string{"mkey\u2029x": "mval\u0085y"})

	var decoded map[string]any
	if err := yaml.Unmarshal([]byte(b.String()), &decoded); err != nil {
		t.Fatalf("yaml.Unmarshal failed: %v\n%s", err, b.String())
	}
	if decoded["key\u2028with\u0085separators"] != "val\ufeffue\u2029" {
		t.Fatalf("key round trip mismatch: %#v", decoded)
	}
	m, ok := decoded["map"].(map[string]any)
	if !ok || m["mkey\u2029x"] != "mval\u0085y" {
		t.Fatalf("flow map key/value round trip mismatch: %#v", decoded["map"])
	}

	pass := "pw\u2028sep\u2029x\u0085z\ufeff"
	p := model.Proxy{
		Type: model.ProxySS, Name: "node\u2028break", Server: "1.2.3.4", Port: 8388,
		SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: pass},
	}
	out, rep, err := ExportMihomoList([]model.Proxy{p})
	if err != nil || rep.ExportedNodes != 1 {
		t.Fatalf("ExportMihomoList failed: err=%v rep=%+v", err, rep)
	}
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("exported mihomo YAML failed to unmarshal: %v\n%s", err, out)
	}
	if len(doc.Proxies) != 1 {
		t.Fatalf("expected 1 proxy after unmarshal, got %d", len(doc.Proxies))
	}
	if doc.Proxies[0]["password"] != pass {
		t.Fatalf("credential did not round-trip: %#v", doc.Proxies[0]["password"])
	}
	name, _ := doc.Proxies[0]["name"].(string)
	if strings.ContainsAny(name, "\r\n\u0085\u2028\u2029") {
		t.Fatalf("node name still contains line separators: %q", name)
	}
}

func TestINIOutputUnicodeLineBreaksCleaned(t *testing.T) {
	nameNode := model.Proxy{
		Type: model.ProxySS, Name: "evil\u2028line\u0085x\u2029", Server: "1.2.3.4", Port: 8388,
		SS: &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw"},
	}
	sOut, sRep := ExportSurge([]model.Proxy{nameNode}, model.SurgeVer6, "")
	lOut, lRep := ExportLoon([]model.Proxy{nameNode}, "")
	qOut, qRep := ExportQuanX([]model.Proxy{nameNode}, "")
	bOut, bRep := ExportSurfboard([]model.Proxy{nameNode}, "")

	type result struct {
		out      string
		exported int
	}
	results := map[string]result{
		"surge":     {sOut, sRep.ExportedNodes},
		"loon":      {lOut, lRep.ExportedNodes},
		"quanx":     {qOut, qRep.ExportedNodes},
		"surfboard": {bOut, bRep.ExportedNodes},
	}
	for name, r := range results {
		if r.exported != 1 {
			t.Fatalf("%s: expected node exported after name cleaning, exported=%d", name, r.exported)
		}
		if strings.ContainsAny(r.out, "\u0085\u2028\u2029") {
			t.Fatalf("%s INI output still contains Unicode line separators:\n%s", name, r.out)
		}
		if !strings.Contains(r.out, "evil line x") {
			t.Fatalf("%s: expected cleaned node name 'evil line x' in output:\n%s", name, r.out)
		}
	}

	// Password containing Unicode line separators must never reach raw INI output.
	pwNode := nameNode
	pwNode.SS = &model.SSConfig{Cipher: "aes-256-gcm", Password: "pw\u2028injected\u0085x"}
	sOut2, _ := ExportSurge([]model.Proxy{pwNode}, model.SurgeVer6, "")
	lOut2, _ := ExportLoon([]model.Proxy{pwNode}, "")
	qOut2, _ := ExportQuanX([]model.Proxy{pwNode}, "")
	bOut2, _ := ExportSurfboard([]model.Proxy{pwNode}, "")
	for name, out := range map[string]string{"surge": sOut2, "loon": lOut2, "quanx": qOut2, "surfboard": bOut2} {
		if strings.ContainsAny(out, "\u0085\u2028\u2029") {
			t.Fatalf("%s INI output leaked Unicode line separators from password", name)
		}
	}
}
