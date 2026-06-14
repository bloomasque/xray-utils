package resolver

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

type vlessURLParams struct {
	finalmask              map[string]any
	hasFinalmask           bool
	mux                    map[string]any
	packetEncoding         string
	seed                   string
	testseed               []uint32
	unknownQueryParameters map[string][]string
	validationWarnings     []string
}

func (params vlessURLParams) hasAny() bool {
	return params.hasFinalmask || params.mux != nil || params.packetEncoding != "" || params.seed != "" || len(params.testseed) > 0 || len(params.unknownQueryParameters) > 0 || len(params.validationWarnings) > 0
}

var vlessQueryAliases = map[string]string{
	"publicKey":            "pbk",
	"password":             "pbk",
	"shortId":              "sid",
	"mldsa65Verify":        "pqv",
	"spiderX":              "spx",
	"serverName":           "sni",
	"fingerprint":          "fp",
	"echConfigList":        "ech",
	"pinnedPeerCertSha256": "pcs",
	"verifyPeerCertByName": "vcn",
	"finalmask":            "fm",
	"finalMask":            "fm",
}

var vlessBoolQueryAliases = map[string]string{
	"allowInsecure": "insecure",
}

var knownVLESSQueryKeys = map[string]struct{}{
	"encryption":      {},
	"flow":            {},
	"type":            {},
	"headerType":      {},
	"path":            {},
	"host":            {},
	"seed":            {},
	"serviceName":     {},
	"authority":       {},
	"mode":            {},
	"extra":           {},
	"fm":              {},
	"security":        {},
	"fp":              {},
	"sni":             {},
	"alpn":            {},
	"ech":             {},
	"pcs":             {},
	"vcn":             {},
	"insecure":        {},
	"pbk":             {},
	"sid":             {},
	"pqv":             {},
	"spx":             {},
	"mux":             {},
	"concurrency":     {},
	"muxConcurrency":  {},
	"xudpConcurrency": {},
	"xudpProxyUDP443": {},
	"packetEncoding":  {},
	"testseed":        {},
}

func prepareVLESSLink(link string) (string, vlessURLParams, error) {
	var params vlessURLParams
	if !strings.HasPrefix(strings.ToLower(link), "vless://") {
		return link, params, nil
	}

	parsed, err := url.Parse(link)
	if err != nil {
		return "", params, fmt.Errorf("parse VLESS URL failed: %w", err)
	}

	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		return "", params, fmt.Errorf("parse VLESS query failed: %w", err)
	}

	params.unknownQueryParameters = preserveUnknownVLESSQueryParameters(query)
	normalizeVLESSQueryAliases(query)
	params.validationWarnings = collectVLESSValidationWarnings(query)

	extracted, err := extractVLESSURLParams(query)
	if err != nil {
		return "", params, err
	}
	extracted.unknownQueryParameters = params.unknownQueryParameters
	extracted.validationWarnings = params.validationWarnings

	parsed.RawQuery = query.Encode()
	return parsed.String(), extracted, nil
}

func normalizeVLESSQueryAliases(query url.Values) {
	for alias, canonical := range vlessQueryAliases {
		values, ok := query[alias]
		if !ok {
			continue
		}

		if _, exists := query[canonical]; !exists {
			query[canonical] = append([]string(nil), values...)
		}
		delete(query, alias)
	}

	for alias, canonical := range vlessBoolQueryAliases {
		values, ok := query[alias]
		if !ok {
			continue
		}

		if _, exists := query[canonical]; !exists {
			query[canonical] = normalizeBoolFlagValues(values)
		}
		delete(query, alias)
	}

	if values, ok := query["insecure"]; ok {
		query["insecure"] = normalizeBoolFlagValues(values)
	}
}

func isVLESSQueryAlias(key string) bool {
	if _, ok := vlessQueryAliases[key]; ok {
		return true
	}
	_, ok := vlessBoolQueryAliases[key]
	return ok
}

func normalizeBoolFlagValues(values []string) []string {
	normalized := make([]string, 0, len(values))
	for _, value := range values {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "1", "true", "yes", "on":
			normalized = append(normalized, "1")
		case "0", "false", "no", "off", "":
			normalized = append(normalized, "0")
		default:
			normalized = append(normalized, value)
		}
	}
	return normalized
}

func preserveUnknownVLESSQueryParameters(query url.Values) map[string][]string {
	unknown := make(map[string][]string)
	for key, values := range query {
		if _, ok := knownVLESSQueryKeys[key]; ok {
			continue
		}

		if isVLESSQueryAlias(key) {
			continue
		}

		unknown[key] = append([]string(nil), values...)
	}

	if len(unknown) == 0 {
		return nil
	}
	return unknown
}

func collectVLESSValidationWarnings(query url.Values) []string {
	warnings := make([]string, 0)

	if query.Get("insecure") == "1" {
		warnings = append(warnings, "dangerous VLESS parameter insecure=1 maps to removed tlsSettings.allowInsecure; prefer certificate pinning or verification names")
	}

	switch strings.ToLower(strings.TrimSpace(query.Get("type"))) {
	case "http":
		warnings = append(warnings, "dangerous VLESS parameter type=http uses removed HTTP transport; use xhttp instead")
	case "h2", "h3", "quic":
		warnings = append(warnings, fmt.Sprintf("dangerous VLESS parameter type=%s uses a removed transport; use xhttp instead", query.Get("type")))
	case "kcp", "mkcp":
		warnings = append(warnings, fmt.Sprintf("dangerous VLESS parameter type=%s may produce removed KCP header/seed fields in bundled xray-core", query.Get("type")))
	}

	security := strings.ToLower(strings.TrimSpace(query.Get("security")))
	if security == "xtls" {
		warnings = append(warnings, "dangerous VLESS parameter security=xtls is legacy and rejected by current xray-core; use tls or reality with xtls-rprx-vision flow")
	} else if security != "" && security != "none" && security != "tls" && security != "reality" {
		warnings = append(warnings, fmt.Sprintf("dangerous VLESS parameter security=%s is not supported by current GlobeVPNX resolver defaults", query.Get("security")))
	}

	return warnings
}

func extractVLESSURLParams(query url.Values) (vlessURLParams, error) {
	var params vlessURLParams

	if fm := query.Get("fm"); fm != "" {
		var finalmask map[string]any
		if err := json.Unmarshal([]byte(fm), &finalmask); err != nil {
			return params, fmt.Errorf("parse fm JSON failed: %w", err)
		}
		if err := normalizeFinalmask(finalmask); err != nil {
			return params, err
		}
		params.finalmask = finalmask
		params.hasFinalmask = true
	}

	mux, err := extractVLESSMuxParams(query)
	if err != nil {
		return params, err
	}
	params.mux = mux

	if packetEncoding := query.Get("packetEncoding"); packetEncoding != "" {
		if err := validatePacketEncoding(packetEncoding); err != nil {
			return params, err
		}
		params.packetEncoding = packetEncoding
	}

	params.seed = query.Get("seed")

	if rawTestseed := query.Get("testseed"); rawTestseed != "" {
		testseed, err := parseUint32List(rawTestseed, "testseed")
		if err != nil {
			return params, err
		}
		params.testseed = testseed
	}

	return params, nil
}

func extractVLESSMuxParams(query url.Values) (map[string]any, error) {
	mux := make(map[string]any)
	hasMux := false

	if query.Has("mux") {
		hasMux = true
		rawMux := strings.TrimSpace(query.Get("mux"))
		if rawMux == "" {
			mux["enabled"] = true
		} else if strings.HasPrefix(rawMux, "{") {
			if err := json.Unmarshal([]byte(rawMux), &mux); err != nil {
				return nil, fmt.Errorf("parse mux JSON failed: %w", err)
			}
		} else if concurrency, err := strconv.ParseInt(rawMux, 10, 16); err == nil {
			mux["enabled"] = true
			mux["concurrency"] = int(concurrency)
		} else {
			enabled, err := parseQueryBool("mux", rawMux)
			if err != nil {
				return nil, err
			}
			mux["enabled"] = enabled
		}
	}

	if query.Has("concurrency") {
		hasMux = true
		concurrency, err := parseQueryInt16("concurrency", query.Get("concurrency"))
		if err != nil {
			return nil, err
		}
		mux["concurrency"] = concurrency
	}

	if query.Has("muxConcurrency") && !query.Has("concurrency") {
		hasMux = true
		concurrency, err := parseQueryInt16("muxConcurrency", query.Get("muxConcurrency"))
		if err != nil {
			return nil, err
		}
		mux["concurrency"] = concurrency
	}

	if query.Has("xudpConcurrency") {
		hasMux = true
		xudpConcurrency, err := parseQueryInt16("xudpConcurrency", query.Get("xudpConcurrency"))
		if err != nil {
			return nil, err
		}
		mux["xudpConcurrency"] = xudpConcurrency
	}

	if query.Has("xudpProxyUDP443") {
		hasMux = true
		xudpProxyUDP443 := query.Get("xudpProxyUDP443")
		switch xudpProxyUDP443 {
		case "", "reject", "allow", "skip":
			mux["xudpProxyUDP443"] = xudpProxyUDP443
		default:
			return nil, fmt.Errorf("xudpProxyUDP443 must be reject, allow, or skip")
		}
	}

	if !hasMux {
		return nil, nil
	}
	if _, ok := mux["enabled"]; !ok {
		mux["enabled"] = true
	}
	if err := validateMuxParams(mux); err != nil {
		return nil, err
	}

	return mux, nil
}

func validateMuxParams(mux map[string]any) error {
	if value, ok := mux["xudpProxyUDP443"].(string); ok {
		switch value {
		case "", "reject", "allow", "skip":
		default:
			return fmt.Errorf("xudpProxyUDP443 must be reject, allow, or skip")
		}
	}
	return nil
}

func validatePacketEncoding(packetEncoding string) error {
	switch packetEncoding {
	case "none", "packet", "xudp":
		return nil
	default:
		return fmt.Errorf("packetEncoding must be none, packet, or xudp")
	}
}

func parseQueryBool(name string, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true, nil
	case "0", "false", "no", "off", "":
		return false, nil
	default:
		return false, fmt.Errorf("%s must be a boolean", name)
	}
}

func parseQueryInt16(name string, raw string) (int, error) {
	value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 16)
	if err != nil {
		return 0, fmt.Errorf("%s must be an int16: %w", name, err)
	}
	return int(value), nil
}

func parseUint32List(raw string, name string) ([]uint32, error) {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") {
		var values []uint32
		if err := json.Unmarshal([]byte(trimmed), &values); err != nil {
			return nil, fmt.Errorf("%s must be a JSON uint32 array: %w", name, err)
		}
		return values, nil
	}

	parts := strings.Split(trimmed, ",")
	values := make([]uint32, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		value, err := strconv.ParseUint(part, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("%s must contain uint32 values: %w", name, err)
		}
		values = append(values, uint32(value))
	}
	return values, nil
}

func normalizeFinalmask(finalmask map[string]any) error {
	if finalmask == nil {
		return fmt.Errorf("fm JSON must be an object")
	}

	for _, key := range []string{"tcp", "udp"} {
		if value, ok := finalmask[key]; ok {
			if value != nil {
				if _, ok := value.([]any); !ok {
					return fmt.Errorf("fm.%s must be an array or null", key)
				}
			}
		} else {
			finalmask[key] = nil
		}
	}

	if _, ok := finalmask["quicParams"]; !ok {
		finalmask["quicParams"] = nil
	}

	return nil
}
