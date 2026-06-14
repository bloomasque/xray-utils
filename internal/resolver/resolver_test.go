package resolver

import (
	"net/url"
	"strings"
	"testing"
)

func TestPrepareVLESSLinkNormalizesAliasesAndExtractsPostProcessingParams(t *testing.T) {
	query := url.Values{
		"type":            {"xhttp"},
		"security":        {"reality"},
		"publicKey":       {"PUBLIC_KEY_ALIAS"},
		"shortId":         {"abcd1234"},
		"mldsa65Verify":   {"VERIFY_ALIAS"},
		"spiderX":         {"/spider"},
		"serverName":      {"cdn.yastatic.net"},
		"fingerprint":     {"firefox"},
		"finalmask":       {`{"tcp":[],"udp":null}`},
		"mux":             {"true"},
		"concurrency":     {"8"},
		"xudpConcurrency": {"16"},
		"unknownOne":      {"kept"},
	}
	link := "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?" + query.Encode() + "#Gold%20Alias%20Test"

	prepared, params, err := prepareVLESSLink(link)
	if err != nil {
		t.Fatalf("prepareVLESSLink returned error: %v", err)
	}

	parsed, err := url.Parse(prepared)
	if err != nil {
		t.Fatalf("prepared link is not a URL: %v", err)
	}
	preparedQuery := parsed.Query()

	for alias := range vlessQueryAliases {
		if preparedQuery.Has(alias) {
			t.Fatalf("prepared query still contains alias %q", alias)
		}
	}

	wantCanonical := map[string]string{
		"pbk": "PUBLIC_KEY_ALIAS",
		"sid": "abcd1234",
		"pqv": "VERIFY_ALIAS",
		"spx": "/spider",
		"sni": "cdn.yastatic.net",
		"fp":  "firefox",
		"fm":  `{"tcp":[],"udp":null}`,
	}
	for key, want := range wantCanonical {
		if got := preparedQuery.Get(key); got != want {
			t.Fatalf("prepared query %s = %q, want %q", key, got, want)
		}
	}

	if got := params.mux["enabled"]; got != true {
		t.Fatalf("mux enabled = %#v, want true", got)
	}
	if got := params.mux["concurrency"]; got != 8 {
		t.Fatalf("mux concurrency = %#v, want 8", got)
	}
	if got := params.mux["xudpConcurrency"]; got != 16 {
		t.Fatalf("mux xudpConcurrency = %#v, want 16", got)
	}
	if got := params.unknownQueryParameters["unknownOne"]; len(got) != 1 || got[0] != "kept" {
		t.Fatalf("unknown query parameters = %#v, want unknownOne=kept", params.unknownQueryParameters)
	}
	if !params.hasFinalmask {
		t.Fatalf("finalmask alias was not parsed")
	}
}

func TestDangerousVLESSValidationWarnsWithoutRejecting(t *testing.T) {
	link := "vless://11111111-1111-1111-1111-111111111111@127.0.0.1:443?type=http&security=xtls&insecure=1#Danger"

	prepared, params, err := prepareVLESSLink(link)
	if err != nil {
		t.Fatalf("prepareVLESSLink rejected dangerous parameters: %v", err)
	}
	if !strings.Contains(prepared, "type=http") || !strings.Contains(prepared, "security=xtls") {
		t.Fatalf("prepared link should warn but preserve dangerous parameters: %s", prepared)
	}

	warnings := strings.Join(params.validationWarnings, "\n")
	for _, want := range []string{"insecure=1", "type=http", "security=xtls"} {
		if !strings.Contains(warnings, want) {
			t.Fatalf("warnings %q do not contain %q", warnings, want)
		}
	}
}

func TestNormalizeOutboundNamesMovesNameFragmentsButKeepsIPSendThrough(t *testing.T) {
	cfg := map[string]any{
		"outbounds": []any{
			map[string]any{"protocol": "vless", "sendThrough": "Gold Alias"},
			map[string]any{"protocol": "vless", "sendThrough": "127.0.0.1"},
		},
	}

	normalizeOutboundNames(cfg)

	outbounds := cfg["outbounds"].([]any)
	nameOutbound := outbounds[0].(map[string]any)
	if got := nameOutbound["tag"]; got != "Gold Alias" {
		t.Fatalf("name outbound tag = %#v, want Gold Alias", got)
	}
	if _, ok := nameOutbound["sendThrough"]; ok {
		t.Fatalf("name outbound sendThrough should be cleared: %#v", nameOutbound)
	}

	ipOutbound := outbounds[1].(map[string]any)
	if got := ipOutbound["sendThrough"]; got != "127.0.0.1" {
		t.Fatalf("IP sendThrough = %#v, want preserved", got)
	}
}
