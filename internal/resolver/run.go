package resolver

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/xtls/libxray/share"
	"github.com/xtls/xray-core/infra/conf"
)

func Run(ctx context.Context, programName string, args []string, stdout, stderr io.Writer) int {
	flagSet := flag.NewFlagSet(programName, flag.ContinueOnError)
	flagSet.SetOutput(stderr)
	outputPath := flagSet.String("o", "xray.generated_blacklist.json", "output Xray JSON file")
	if err := flagSet.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}

	inputs := flagSet.Args()
	if len(inputs) == 0 {
		printUsage(stderr, programName)
		return 2
	}

	var merged map[string]any
	totalLinks := 0
	totalParsed := 0
	totalFailed := 0

	for inputIndex, input := range inputs {
		fmt.Fprintf(stdout, "\n========== INPUT %d/%d ==========\n%s\n", inputIndex+1, len(inputs), input)

		text, err := readInput(ctx, input)
		if err != nil {
			fmt.Fprintf(stderr, "read failed for %s: %v\n", input, err)
			continue
		}

		text = maybeDecodeBase64(text)
		links := extractShareLinks(text)

		fmt.Fprintf(stdout, "found_links=%d\n", len(links))
		if len(links) == 0 {
			cfg, err := share.ConvertShareLinksToXrayJson(text)
			if err != nil {
				totalFailed++
				fmt.Fprintf(stderr, "parse failed input=%d: %v\n", inputIndex+1, err)
				continue
			}

			cfgMap, err := toMap(cfg)
			if err != nil {
				totalFailed++
				fmt.Fprintf(stderr, "json convert failed input=%d: %v\n", inputIndex+1, err)
				continue
			}

			normalizeOutboundNames(cfgMap)

			if merged == nil {
				merged = cfgMap
			} else {
				mergeOutbounds(merged, cfgMap)
			}

			totalParsed++
			reportParsedOutbounds(stdout, cfg, totalParsed, inputIndex+1, 0)

			continue
		}

		for linkIndex, link := range links {
			totalLinks++

			preparedLink, vlessParams, err := prepareVLESSLink(link)
			if err != nil {
				totalFailed++
				fmt.Fprintf(stderr, "VLESS parameter parse failed input=%d link=%d: %v\n", inputIndex+1, linkIndex+1, err)
				continue
			}

			for _, warning := range vlessParams.validationWarnings {
				fmt.Fprintf(stderr, "WARNING input=%d link=%d: %s\n", inputIndex+1, linkIndex+1, warning)
			}

			cfg, err := share.ConvertShareLinksToXrayJson(preparedLink)
			if err != nil {
				totalFailed++
				fmt.Fprintf(stderr, "parse failed input=%d link=%d: %v\n", inputIndex+1, linkIndex+1, err)
				continue
			}

			cfgMap, err := toMap(cfg)
			if err != nil {
				totalFailed++
				fmt.Fprintf(stderr, "json convert failed input=%d link=%d: %v\n", inputIndex+1, linkIndex+1, err)
				continue
			}

			normalizeOutboundNames(cfgMap)

			if vlessParams.hasAny() {
				if err := injectVLESSURLParams(cfgMap, vlessParams); err != nil {
					totalFailed++
					fmt.Fprintf(stderr, "VLESS parameter inject failed input=%d link=%d: %v\n", inputIndex+1, linkIndex+1, err)
					continue
				}
			}

			if merged == nil {
				merged = cfgMap
			} else {
				mergeOutbounds(merged, cfgMap)
			}

			totalParsed++
			reportParsedOutbounds(stdout, cfg, totalParsed, inputIndex+1, linkIndex+1)
		}
	}

	if merged == nil {
		fmt.Fprintln(stderr, "no valid links were parsed")
		return 1
	}

	b, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		panic(fmt.Errorf("marshal merged Xray JSON failed: %w", err))
	}

	if err := os.WriteFile(*outputPath, b, 0o644); err != nil {
		panic(fmt.Errorf("write output file failed: %w", err))
	}

	fmt.Fprintf(stdout, "\nWritten merged Xray JSON to %s\n", *outputPath)
	fmt.Fprintf(stdout, "Total links: %d\n", totalLinks)
	fmt.Fprintf(stdout, "Parsed links: %d\n", totalParsed)
	fmt.Fprintf(stdout, "Failed links: %d\n", totalFailed)
	return 0
}

func printUsage(stderr io.Writer, programName string) {
	if _, err := fmt.Fprintf(stderr, "usage: %s [-o output.json] <subscription-url-or-file> [more...]\n", programName); err != nil {
		fmt.Fprintf(stderr, "failed to write usage: %v\n", err)
	}
}

func reportParsedOutbounds(stdout io.Writer, cfg *conf.Config, totalParsed, inputIndex, linkIndex int) {
	for i, ob := range cfg.OutboundConfigs {
		name := outboundName(ob.SendThrough, ob.Tag)

		fmt.Fprintf(stdout, "\n# parsed=%d input=%d link=%d outbound=%d name=%s protocol=%s\n", totalParsed, inputIndex, linkIndex, i+1, name, ob.Protocol)

		var raw map[string]any
		if ob.Settings != nil {
			if err := json.Unmarshal(*ob.Settings, &raw); err != nil {
				fmt.Fprintf(stdout, "settings_parse_error=%v\n", err)
			} else {
				printDialTarget(stdout, ob.Protocol, raw)
			}
		}

		if ob.StreamSetting != nil {
			b, err := json.MarshalIndent(ob.StreamSetting, "", "  ")
			if err != nil {
				fmt.Fprintf(stdout, "stream_settings_marshal_error=%v\n", err)
			} else {
				fmt.Fprintf(stdout, "streamSettings=%s\n", string(b))
			}
		}
	}
}
