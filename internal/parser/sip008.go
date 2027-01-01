package parser

import (
	"encoding/json"
	"strings"

	"subconverter/internal/model"
)

type sipEntry struct {
	Remarks     string `json:"remarks"`
	Server      string `json:"server"`
	Password    string `json:"password"`
	Method      string `json:"method"`
	Plugin      string `json:"plugin"`
	Encryption  string `json:"encryption"`
	PluginOpts  string `json:"plugin_options"`
	PluginOpts2 string `json:"plugin_opts"`
	Port        int    `json:"port"`
	ServerPort  int    `json:"server_port"`
}

func (e sipEntry) toProxy(def sipEntry) (model.Proxy, bool) {
	port := e.Port
	if port == 0 {
		port = e.ServerPort
		if port == 0 {
			port = def.Port
		}
	}
	cipher := strings.TrimSpace(firstStr(e.Encryption, e.Method, def.Encryption))
	p := model.Proxy{
		Type: model.ProxySS, Name: e.Remarks, Server: strings.TrimSpace(e.Server), Port: port, SS: &model.SSConfig{Cipher: cipher, Password: firstStr(e.Password, def.Password)},
	}
	if p.Server == "" || !p.ValidPort() || cipher == "" {
		return model.Proxy{}, false
	}
	if plugin := firstStr(e.Plugin, def.Plugin); plugin != "" {
		if opts := firstStr(e.PluginOpts, e.PluginOpts2, def.PluginOpts); opts != "" {
			plugin += ";" + opts
		}
		applySSPlugin(&p, plugin, nil)
	}
	return p, true
}

func parseSIP008(raw string) (ParseResult, bool) {
	t := strings.TrimSpace(raw)
	if !strings.HasPrefix(t, "{") || !strings.Contains(t, `"servers"`) {
		return ParseResult{}, false
	}
	var raws struct {
		Servers []json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal([]byte(t), &raws); err != nil || len(raws.Servers) == 0 {
		return ParseResult{}, false
	}
	var res ParseResult
	for _, raw := range raws.Servers {
		var e sipEntry
		if err := json.Unmarshal(raw, &e); err == nil {
			res.add(e.toProxy(sipEntry{}))
		} else {
			res.BadLines++
		}
	}
	return res, true
}

func parseSSD(link string) (ParseResult, bool) {
	dec, ok := decodeBase64(strings.TrimSpace(link[len("ssd://"):]))
	if !ok {
		return ParseResult{BadLines: 1}, true
	}
	var doc struct {
		Port       int        `json:"port"`
		Encryption string     `json:"encryption"`
		Password   string     `json:"password"`
		Plugin     string     `json:"plugin"`
		PluginOpts string     `json:"plugin_options"`
		Servers    []sipEntry `json:"servers"`
	}
	if err := json.Unmarshal([]byte(dec), &doc); err != nil || len(doc.Servers) == 0 {
		return ParseResult{BadLines: 1}, true
	}
	def := sipEntry{Port: doc.Port, Encryption: doc.Encryption, Password: doc.Password, Plugin: doc.Plugin, PluginOpts: doc.PluginOpts}
	var res ParseResult
	for _, s := range doc.Servers {
		res.add(s.toProxy(def))
	}
	return res, true
}
