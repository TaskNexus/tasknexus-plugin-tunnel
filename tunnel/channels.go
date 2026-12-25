package main

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
)

const (
	UpstreamBackend   = "backend"
	UpstreamWebsocket = "websocket"
	ChannelWebhook    = "webhook"
	DefaultMaxBody    = int64(1 << 20)
)

type ChannelRule struct {
	Name               string
	Upstream           string
	AllowedMethods     map[string]struct{}
	PathPattern        *regexp.Regexp
	MaxBodyBytes       int64
	InjectRelayHeaders bool
}

var builtInChannels = map[string]ChannelRule{
	ChannelWebhook: {
		Name:     ChannelWebhook,
		Upstream: UpstreamBackend,
		AllowedMethods: map[string]struct{}{
			http.MethodPost: {},
		},
		PathPattern:        regexp.MustCompile(`^/api/tasks/webhook/[A-Za-z0-9_-]{16,64}/trigger/?$`),
		MaxBodyBytes:       DefaultMaxBody,
		InjectRelayHeaders: true,
	},
}

func ParseChannelList(raw string) ([]string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return []string{ChannelWebhook}, nil
	}
	parts := strings.Split(trimmed, ",")
	return NormalizeChannelNames(parts)
}

func NormalizeChannelNames(names []string) ([]string, error) {
	unique := make(map[string]struct{}, len(names))
	for _, raw := range names {
		name := strings.TrimSpace(strings.ToLower(raw))
		if name == "" {
			continue
		}
		if _, exists := builtInChannels[name]; !exists {
			return nil, fmt.Errorf("不支持的隧道能力通道: %s", name)
		}
		unique[name] = struct{}{}
	}
	result := make([]string, 0, len(unique))
	for name := range unique {
		result = append(result, name)
	}
	sort.Strings(result)
	return result, nil
}

func MatchChannel(allowedChannels []string, method string, path string) (ChannelRule, bool, bool) {
	upperMethod := strings.ToUpper(strings.TrimSpace(method))
	for _, channelName := range allowedChannels {
		rule, exists := builtInChannels[channelName]
		if !exists {
			continue
		}
		if !rule.PathPattern.MatchString(path) {
			continue
		}
		if len(rule.AllowedMethods) == 0 {
			return rule, true, true
		}
		if _, ok := rule.AllowedMethods[upperMethod]; ok {
			return rule, true, true
		}
		return rule, true, false
	}
	return ChannelRule{}, false, false
}
