package main

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"
)

const (
	RelayHeaderFlag    = "X-Webhook-Relay"
	RelayHeaderToken   = "X-Webhook-Relay-Token"
	TunnelHeaderFlag   = "X-Tunnel-Channel"
	TunnelHeaderToken  = "X-Tunnel-Token"
)

var reservedTunnelHeaders = []string{
	RelayHeaderFlag,
	RelayHeaderToken,
	TunnelHeaderFlag,
	TunnelHeaderToken,
}

func StripReservedTunnelHeaders(header http.Header) {
	for _, name := range reservedTunnelHeaders {
		header.Del(name)
	}
}

func IsBearerAuthorized(request *http.Request, expectedToken string) bool {
	if expectedToken == "" {
		return false
	}
	authorization := strings.TrimSpace(request.Header.Get("Authorization"))
	if !strings.HasPrefix(authorization, "Bearer ") {
		return false
	}
	provided := strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer "))
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expectedToken)) == 1
}

func WriteJSON(writer http.ResponseWriter, statusCode int, payload any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(statusCode)
	_ = json.NewEncoder(writer).Encode(payload)
}

func WriteJSONError(writer http.ResponseWriter, statusCode int, message string) {
	WriteJSON(writer, statusCode, map[string]string{"error": message})
}
