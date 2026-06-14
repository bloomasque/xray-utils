package resolver

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
)

var shareLinkRegex = regexp.MustCompile(`(?i)(vless|vmess|trojan|ss|socks|hysteria2|hy2)://[^\s]+`)

func readInput(ctx context.Context, pathOrURL string) (string, error) {
	if strings.HasPrefix(pathOrURL, "http://") {
		return "", fmt.Errorf("insecure http:// URL is not allowed: %s", pathOrURL)
	}

	if strings.HasPrefix(pathOrURL, "https://") {
		client := &http.Client{Timeout: 30 * time.Second}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, pathOrURL, nil)
		if err != nil {
			return "", err
		}

		response, err := client.Do(request)
		if err != nil {
			return "", err
		}
		defer response.Body.Close()

		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return "", fmt.Errorf("http error: %s", response.Status)
		}

		body, err := io.ReadAll(response.Body)
		return string(body), err
	}

	body, err := os.ReadFile(pathOrURL)
	return string(body), err
}

func maybeDecodeBase64(text string) string {
	trimmed := strings.TrimSpace(text)

	if strings.Contains(trimmed, "://") {
		return text
	}

	compact := strings.Join(strings.Fields(trimmed), "")
	if compact == "" {
		return text
	}

	padded := compact + strings.Repeat("=", (4-len(compact)%4)%4)

	decoded, err := base64.StdEncoding.DecodeString(padded)
	if err == nil && strings.Contains(string(decoded), "://") {
		return string(decoded)
	}

	decoded, err = base64.URLEncoding.DecodeString(padded)
	if err == nil && strings.Contains(string(decoded), "://") {
		return string(decoded)
	}

	return text
}

func extractShareLinks(text string) []string {
	matches := shareLinkRegex.FindAllString(text, -1)

	seen := make(map[string]struct{}, len(matches))
	result := make([]string, 0, len(matches))

	for _, link := range matches {
		link = strings.TrimSpace(link)
		link = strings.TrimRight(link, "\r\n\t ")

		if _, ok := seen[link]; ok {
			continue
		}

		seen[link] = struct{}{}
		result = append(result, link)
	}

	return result
}
