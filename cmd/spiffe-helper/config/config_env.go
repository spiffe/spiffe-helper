package config

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	// Environment variable key for JWTSVIDs JSON array
	envJWTSVIDsKey = "SPIFFE_HELPER_JWT_SVIDS"
)

// parseJWTSVIDsEnv parses SPIFFE_HELPER_JWT_SVIDS as a YAML/JSON array.
// Expected format:
//
//	SPIFFE_HELPER_JWT_SVIDS='[{"jwt_audience":"aud","jwt_svid_file_name":"file.token","jwt_extra_audiences":["extra"]}]'
func parseJWTSVIDsEnv(value string) (interface{}, error) {
	jwtSVIDsJSON := strings.TrimSpace(value)
	if jwtSVIDsJSON == "" {
		return nil, nil
	}

	var jwtSVIDs []JWTConfig
	if err := yaml.Unmarshal([]byte(jwtSVIDsJSON), &jwtSVIDs); err != nil {
		return nil, fmt.Errorf("invalid value for %s: must be a YAML/JSON array of JWT SVID objects: %w", envJWTSVIDsKey, err)
	}

	return jwtSVIDs, nil
}

func parseFileModeEnv(value string) (interface{}, error) {
	value = strings.TrimPrefix(strings.TrimSpace(value), "0o")
	mode, err := strconv.ParseUint(value, 8, 32)
	if err != nil {
		return nil, fmt.Errorf("must be an octal file mode: %w", err)
	}
	if mode > 0777 {
		return nil, fmt.Errorf("must be no greater than 0777")
	}

	return FileMode(mode), nil
}

func environmentOverrides() (map[string]string, []string, error) {
	known := map[string]struct{}{
		"ADD_INTERMEDIATES_TO_BUNDLE": {}, "AGENT_ADDRESS": {}, "CMD": {}, "CMD_ARGS": {},
		"PID_FILE_NAME": {}, "CERT_DIR": {}, "CERT_FILE_MODE": {}, "KEY_FILE_MODE": {},
		"JWT_BUNDLE_FILE_MODE": {}, "JWT_SVID_FILE_MODE": {}, "INCLUDE_FEDERATED_DOMAINS": {},
		"OMIT_EXPIRED": {}, "RENEW_SIGNAL": {}, "DAEMON_MODE": {}, "HINT": {}, "LOG_LEVEL": {},
		"SVID_FILE_NAME": {}, "SVID_KEY_FILE_NAME": {}, "SVID_BUNDLE_FILE_NAME": {},
		"JWT_SVIDS": {}, "JWT_BUNDLE_FILE_NAME": {},
		"HEALTH_LISTENER_ENABLED": {}, "HEALTH_BIND_PORT": {},
		"HEALTH_LIVENESS_PATH": {}, "HEALTH_READINESS_PATH": {},
	}

	overrides := make(map[string]string)
	keys := make([]string, 0)
	for _, entry := range os.Environ() {
		key, value, ok := strings.Cut(entry, "=")
		if !ok || !strings.HasPrefix(key, envPrefix) {
			continue
		}
		shortKey := strings.TrimPrefix(key, envPrefix)
		if _, ok := known[shortKey]; !ok {
			return nil, nil, fmt.Errorf("unknown environment variable %s", key)
		}
		if key == envPrefix+"JWT_SVIDS" && strings.TrimSpace(value) == "" {
			continue
		}
		overrides[key] = value
		keys = append(keys, key)
	}
	return overrides, keys, nil
}
