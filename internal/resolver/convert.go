package resolver

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
)

func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}

	var result map[string]any
	if err := json.Unmarshal(b, &result); err != nil {
		return nil, err
	}

	return result, nil
}

func injectVLESSURLParams(cfgMap map[string]any, params vlessURLParams) error {
	outbound, err := firstVLESSOutbound(cfgMap)
	if err != nil {
		return err
	}

	if params.mux != nil {
		outbound["mux"] = params.mux
	}

	if params.packetEncoding != "" || params.seed != "" || len(params.testseed) > 0 {
		settings := ensureMap(outbound, "settings")
		if params.packetEncoding != "" {
			settings["packetEncoding"] = params.packetEncoding
		}
		if params.seed != "" {
			settings["seed"] = params.seed
		}
		if len(params.testseed) > 0 {
			settings["testseed"] = params.testseed
		}
	}

	if params.hasFinalmask {
		streamSettings := ensureMap(outbound, "streamSettings")
		streamSettings["finalmask"] = params.finalmask
	}

	if len(params.unknownQueryParameters) > 0 || len(params.validationWarnings) > 0 {
		debug := ensureMap(outbound, "resolverDebug")
		if len(params.unknownQueryParameters) > 0 {
			debug["unknownQueryParameters"] = params.unknownQueryParameters
		}
		if len(params.validationWarnings) > 0 {
			debug["validationWarnings"] = params.validationWarnings
		}
	}

	return nil
}

func firstVLESSOutbound(cfgMap map[string]any) (map[string]any, error) {
	outbounds, ok := cfgMap["outbounds"].([]any)
	if !ok || len(outbounds) == 0 {
		return nil, fmt.Errorf("converted config has no outbounds")
	}

	for _, outboundValue := range outbounds {
		outbound, ok := outboundValue.(map[string]any)
		if !ok {
			continue
		}

		protocol, _ := outbound["protocol"].(string)
		if protocol == "vless" {
			return outbound, nil
		}
	}

	return nil, fmt.Errorf("converted config has no VLESS outbound")
}

func ensureMap(parent map[string]any, key string) map[string]any {
	child, ok := parent[key].(map[string]any)
	if !ok {
		child = make(map[string]any)
		parent[key] = child
	}
	return child
}

func printDialTarget(w io.Writer, protocol string, raw map[string]any) {
	var address string
	var port any

	switch protocol {
	case "vless", "vmess":
		address, port = extractFromFirstArrayObject(raw, "vnext")

	case "trojan", "shadowsocks", "socks", "http":
		address, port = extractFromFirstArrayObject(raw, "servers")

	case "hysteria", "hysteria2":
		address, _ = raw["address"].(string)
		port = raw["port"]

		if address == "" {
			address, port = extractFromFirstArrayObject(raw, "servers")
		}

	default:
		fmt.Fprintf(w, "unsupported_protocol=%s settings=%v\n", protocol, raw)
		return
	}

	if address == "" {
		fmt.Fprintf(w, "dial=NOT_FOUND raw_settings=%v\n", raw)
		return
	}

	fmt.Fprintf(w, "dial=%s:%v\n", address, port)

	if net.ParseIP(address) == nil {
		ips, err := net.LookupHost(address)
		if err != nil {
			fmt.Fprintf(w, "resolved=ERROR: %v\n", err)
		} else {
			fmt.Fprintf(w, "resolved=%v\n", ips)
		}
	}
}

func extractFromFirstArrayObject(raw map[string]any, key string) (string, any) {
	arr, ok := raw[key].([]any)
	if !ok || len(arr) == 0 {
		return "", nil
	}

	obj, ok := arr[0].(map[string]any)
	if !ok {
		return "", nil
	}

	address, _ := obj["address"].(string)
	port := obj["port"]

	return address, port
}
