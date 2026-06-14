package resolver

func mergeOutbounds(dst map[string]any, src map[string]any) {
	dstOutbounds, _ := dst["outbounds"].([]any)
	srcOutbounds, _ := src["outbounds"].([]any)

	dst["outbounds"] = append(dstOutbounds, srcOutbounds...)
}
