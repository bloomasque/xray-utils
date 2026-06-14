package resolver

import (
	"net"
	"strings"
)

func normalizeOutboundNames(cfgMap map[string]any) {
	outbounds, ok := cfgMap["outbounds"].([]any)
	if !ok {
		return
	}

	for _, outboundValue := range outbounds {
		outbound, ok := outboundValue.(map[string]any)
		if !ok {
			continue
		}

		sendThrough, _ := outbound["sendThrough"].(string)
		delete(outbound, "sendThrough")

		if sendThrough == "" {
			continue
		}
		if looksLikeOutboundName(sendThrough) {
			outbound["tag"] = sendThrough
			continue
		}
		outbound["sendThrough"] = sendThrough
	}
}

func looksLikeOutboundName(value string) bool {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return false
	}

	return net.ParseIP(strings.Trim(trimmed, "[]")) == nil
}

func outboundName(sendThrough *string, tag string) string {
	if sendThrough != nil && *sendThrough != "" {
		return *sendThrough
	}

	if tag != "" {
		return tag
	}

	return "-"
}
