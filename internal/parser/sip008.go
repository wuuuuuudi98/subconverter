package parser

import (
	"encoding/json"
	"net/url"
	"strings"

	"subconverter/internal/model"
)

// parseSIP008 parses Shadowsocks SIP008 JSON subscription format ({"version":1,"servers":[...]}).
func parseSIP008(raw string) (ParseResult, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "{") || !strings.Contains(trimmed, `"servers"`) {
		return ParseResult{}, false
	}

	var doc struct {
		Servers []json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal([]byte(trimmed), &doc); err != nil || len(doc.Servers) == 0 {
		return ParseResult{}, false
	}

	type sip008Server struct {
		Remarks    string `json:"remarks"`
		Server     string `json:"server"`
		ServerPort int    `json:"server_port"`
		Password   string `json:"password"`
		Method     string `json:"method"`
		Plugin     string `json:"plugin"`
		PluginOpts string `json:"plugin_opts"`
	}

	var res ParseResult
	for _, rawEntry := range doc.Servers {
		var s sip008Server
		if err := json.Unmarshal(rawEntry, &s); err != nil {
			res.BadLines++
			continue
		}
		if strings.TrimSpace(s.Server) == "" || s.ServerPort < 1 || s.ServerPort > 65535 || strings.TrimSpace(s.Method) == "" {
			res.BadLines++
			continue
		}
		p := model.Proxy{
			Type:   model.ProxySS,
			Name:   s.Remarks,
			Server: strings.TrimSpace(s.Server),
			Port:   s.ServerPort,
			SS: &model.SSConfig{
				Cipher:   strings.TrimSpace(s.Method),
				Password: s.Password,
			},
		}
		if s.Plugin != "" {
			pluginSpec := s.Plugin
			if s.PluginOpts != "" {
				pluginSpec += ";" + s.PluginOpts
			}
			applySSPlugin(&p, pluginSpec, url.Values{})
		}
		res.Nodes = append(res.Nodes, p)
	}
	return res, true
}

// parseSSD parses ShadowsocksD (ssd://base64(json)) subscription links.
func parseSSD(link string) (ParseResult, bool) {
	if !strings.HasPrefix(strings.ToLower(link), "ssd://") {
		return ParseResult{}, false
	}
	payload := strings.TrimSpace(link[len("ssd://"):])
	decoded, ok := decodeBase64(payload)
	if !ok {
		return ParseResult{BadLines: 1}, true
	}

	var doc struct {
		Airport    string `json:"airport"`
		Port       int    `json:"port"`
		Encryption string `json:"encryption"`
		Password   string `json:"password"`
		Plugin     string `json:"plugin"`
		PluginOpts string `json:"plugin_options"`
		Servers    []struct {
			Server     string `json:"server"`
			Port       int    `json:"port"`
			Encryption string `json:"encryption"`
			Password   string `json:"password"`
			Remarks    string `json:"remarks"`
			Plugin     string `json:"plugin"`
			PluginOpts string `json:"plugin_options"`
		} `json:"servers"`
	}
	if err := json.Unmarshal([]byte(decoded), &doc); err != nil || len(doc.Servers) == 0 {
		return ParseResult{BadLines: 1}, true
	}

	var res ParseResult
	for _, s := range doc.Servers {
		port := s.Port
		if port == 0 {
			port = doc.Port
		}
		cipher := s.Encryption
		if cipher == "" {
			cipher = doc.Encryption
		}
		password := s.Password
		if password == "" {
			password = doc.Password
		}
		if strings.TrimSpace(s.Server) == "" || port < 1 || port > 65535 || cipher == "" {
			res.BadLines++
			continue
		}
		p := model.Proxy{
			Type:   model.ProxySS,
			Name:   s.Remarks,
			Server: strings.TrimSpace(s.Server),
			Port:   port,
			SS: &model.SSConfig{
				Cipher:   cipher,
				Password: password,
			},
		}
		plugin := s.Plugin
		if plugin == "" {
			plugin = doc.Plugin
		}
		pluginOpts := s.PluginOpts
		if pluginOpts == "" {
			pluginOpts = doc.PluginOpts
		}
		if plugin != "" {
			spec := plugin
			if pluginOpts != "" {
				spec += ";" + pluginOpts
			}
			applySSPlugin(&p, spec, url.Values{})
		}
		res.Nodes = append(res.Nodes, p)
	}
	return res, true
}
