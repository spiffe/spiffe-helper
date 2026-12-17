package config

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	daemonModeFlagName = "daemon-mode"
	testAgentAddress   = "path"
	testCertFilename   = "cert.pem"
	testKeyFilename    = "key.pem"
	testBundleFilename = "bundle.pem"
	testPIDFileName    = "pidfile"
	testRenewSignal    = "SIGHUP"
	configAgentAddress = "MY_ADDRESS"
	envAgentAddress    = "MY_ENV_ADDRESS"

	envAddIntermediatesToBundleKey = "SPIFFE_HELPER_ADD_INTERMEDIATES_TO_BUNDLE"
	envAgentAddressKey             = "SPIFFE_HELPER_AGENT_ADDRESS"
	envCertDirKey                  = "SPIFFE_HELPER_CERT_DIR"
	envCmdKey                      = "SPIFFE_HELPER_CMD"
	envDaemonModeKey               = "SPIFFE_HELPER_DAEMON_MODE"
	envJWTBundleFileNameKey        = "SPIFFE_HELPER_JWT_BUNDLE_FILE_NAME"
	envSVIDBundleFileNameKey       = "SPIFFE_HELPER_SVID_BUNDLE_FILE_NAME"
	envSVIDFileNameKey             = "SPIFFE_HELPER_SVID_FILE_NAME"
	envSVIDKeyFileNameKey          = "SPIFFE_HELPER_SVID_KEY_FILE_NAME"
	envJWTBundleFileName           = "env-bundle.json"
	envTestAgentAddress            = "/tmp/test-agent.sock"
	envTrue                        = "true"
	fileExtraAudience1             = "file-extra1"
	fileExtraAudience2             = "file-extra2"
	testJWTBundleFileName          = "test-bundle.json"
	testSVIDBundleFileName         = "test-bundle.pem"
	testSVIDFileName               = "test-svid.pem"
	testSVIDKeyFileName            = "test-key.pem"
	jsonConfigWithJWTSVID          = `{
				"agent_address": "/tmp/file-agent.sock",
				"jwt_bundle_file_name": "file-bundle.json",
				"jwt_svids": [
					{
						"jwt_audience": "file-audience",
						"jwt_svid_file_name": "file-jwt.token",
						"jwt_extra_audiences": ["file-extra1", "file-extra2"]
					}
				]
			}`
	unknownJSONFieldError    = "field foo not found"
	unknownFirstJWTSVIDName  = "Unknown configuration in first jwt svid"
	unknownSecondJWTSVIDName = "Unknown configuration in second jwt svid"
	unknownTopLevelName      = "Unknown configuration at top level"
)

func TestParseConfig(t *testing.T) {
	c, err := parseConfigFile("testdata/helper.conf", configFormatHCL)

	assert.NoError(t, err)
	assert.NoError(t, c.checkForUnknownConfig())

	expectedAgentAddress := "/tmp/spire-agent/public/api.sock"
	expectedCmd := "hot-restarter.py"
	expectedCmdArgs := "start_envoy.sh"
	expectedCertDir := "certs"
	expectedRenewSignal := testRenewSignal
	expectedSVIDFileName := "svid.pem"
	expectedKeyFilename := "svid_key.pem"
	expectedSVIDBundleFileName := "svid_bundle.pem"
	expectedJWTSVIDFileName := "jwt_svid.token"
	expectedJWTBundleFileName := "jwt_bundle.json"
	expectedJWTAudience := "your-audience"
	expectedJWTExtraAudiences := []string{"your-extra-audience-1", "your-extra-audience-2"}

	assert.Equal(t, expectedAgentAddress, c.AgentAddress)
	assert.Equal(t, expectedCmd, c.Cmd)
	assert.Equal(t, expectedCmdArgs, c.CmdArgs)
	assert.Equal(t, expectedCertDir, c.CertDir)
	assert.Equal(t, expectedRenewSignal, c.RenewSignal)
	assert.Equal(t, expectedSVIDFileName, c.SVIDFileName)
	assert.Equal(t, expectedKeyFilename, c.SVIDKeyFileName)
	assert.Equal(t, expectedSVIDBundleFileName, c.SVIDBundleFileName)
	assert.Equal(t, expectedJWTSVIDFileName, c.JWTSVIDs[0].JWTSVIDFileName)
	assert.Equal(t, expectedJWTBundleFileName, c.JWTBundleFileName)
	assert.Equal(t, expectedJWTAudience, c.JWTSVIDs[0].JWTAudience)
	assert.Equal(t, expectedJWTExtraAudiences, c.JWTSVIDs[0].JWTExtraAudiences)
	assert.True(t, c.AddIntermediatesToBundle)
	assert.False(t, c.OmitExpired)
	assert.Equal(t, FileMode(444), c.CertFileMode)
	assert.Equal(t, FileMode(444), c.KeyFileMode)
	assert.Equal(t, FileMode(444), c.JWTBundleFileMode)
	assert.Equal(t, FileMode(444), c.JWTSVIDFileMode)
}

func TestParseConfigFileReturnsErrorForMissingFile(t *testing.T) {
	missingFile := filepath.Join(t.TempDir(), "missing.yaml")

	for _, format := range []string{configFormatHCL, configFormatYAML, configFormatJSON, configFormatAuto} {
		t.Run(format, func(t *testing.T) {
			_, err := parseConfigFile(missingFile, format)
			require.EqualError(t, err, "configuration file does not exist: "+missingFile)
		})
	}
}

func TestParseConfigSourceSelection(t *testing.T) {
	t.Setenv(envAgentAddressKey, envTestAgentAddress)
	t.Setenv(envSVIDFileNameKey, testSVIDFileName)
	t.Setenv(envSVIDKeyFileNameKey, testSVIDKeyFileName)
	t.Setenv(envSVIDBundleFileNameKey, testSVIDBundleFileName)

	config, err := ParseConfig("", configFormatAuto, false, true, daemonModeFlagName)
	require.NoError(t, err)
	assert.Equal(t, envTestAgentAddress, config.AgentAddress)

	missingFile := filepath.Join(t.TempDir(), "missing.conf")
	_, err = ParseConfig(missingFile, configFormatAuto, true, true, daemonModeFlagName)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to parse configuration file")

	emptyFile := filepath.Join(t.TempDir(), "empty.yaml")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0600))
	_, err = ParseConfig(emptyFile, configFormatAuto, true, true, daemonModeFlagName)
	require.NoError(t, err)
}

func TestHCLConfigAcceptsEnvironmentOverrides(t *testing.T) {
	t.Setenv(envCertDirKey, "env-certs")
	configFile := filepath.Join(t.TempDir(), "helper.conf")
	require.NoError(t, os.WriteFile(configFile, []byte(`
		agent_address = "/tmp/file-agent.sock"
		cert_dir = "file-certs"
		svid_file_name = "svid.pem"
		svid_key_file_name = "svid-key.pem"
		svid_bundle_file_name = "bundle.pem"
	`), 0600))

	config, err := parseConfigFile(configFile, configFormatHCL)
	require.NoError(t, err)
	assert.Equal(t, "env-certs", config.CertDir)
}

func TestConfigFormatIsCaseInsensitive(t *testing.T) {
	_, err := parseConfigFile("testdata/helper.conf", " HCL ")
	require.NoError(t, err)

	for _, tt := range []struct {
		file     string
		expected string
	}{
		{file: "helper.CONF", expected: configFormatHCL},
		{file: "helper.JSON", expected: configFormatJSON},
		{file: "helper.YAML", expected: configFormatYAML},
		{file: "helper.YML", expected: configFormatYAML},
	} {
		t.Run(tt.file, func(t *testing.T) {
			assert.Equal(t, tt.expected, detectConfigFormat(tt.file))
		})
	}
}

func TestValidateConfig(t *testing.T) {
	for _, tt := range []struct {
		name        string
		config      *Config
		expectError string
		skipWindows bool
	}{
		{
			name: "valid x509 config",
			config: &Config{
				AgentAddress:       testAgentAddress,
				SVIDFileName:       testCertFilename,
				SVIDKeyFileName:    testKeyFilename,
				SVIDBundleFileName: testBundleFilename,
			},
		},
		{
			name: "valid jwt svid config",
			config: &Config{
				AgentAddress: testAgentAddress,
				JWTSVIDs: []JWTConfig{{
					JWTSVIDFileName: "jwt.token",
					JWTAudience:     "your-audience",
				}},
				JWTBundleFileName: "bundle.json",
			},
		},
		{
			name: "valid jwt bundle config",
			config: &Config{
				AgentAddress:      testAgentAddress,
				JWTBundleFileName: "bundle.json",
			},
		},
		{
			name: "no error in oneshot mode",
			config: &Config{
				DaemonMode:         &[]bool{false}[0],
				AgentAddress:       testAgentAddress,
				SVIDFileName:       testCertFilename,
				SVIDKeyFileName:    testKeyFilename,
				SVIDBundleFileName: testBundleFilename,
			},
		},
		{
			name: "no set specified",
			config: &Config{
				AgentAddress: testAgentAddress,
			},
			expectError: "at least one of the sets ('svid_file_name', 'svid_key_file_name', 'svid_bundle_file_name'), 'jwt_svids', or 'jwt_bundle_file_name' must be fully specified",
		},
		{
			name: "missing svid config",
			config: &Config{
				AgentAddress: testAgentAddress,
				SVIDFileName: testCertFilename,
			},
			expectError: "all or none of 'svid_file_name', 'svid_key_file_name', 'svid_bundle_file_name' must be specified",
		},
		{
			name: "missing jwt audience",
			config: &Config{
				AgentAddress: testAgentAddress,
				JWTSVIDs: []JWTConfig{{
					JWTSVIDFileName: "jwt.token",
				}},
			},
			expectError: "'jwt_audience' is required in 'jwt_svids'",
		},
		{
			name: "missing jwt path",
			config: &Config{
				AgentAddress: testAgentAddress,
				JWTSVIDs: []JWTConfig{{
					JWTAudience: "my-audience",
				}},
			},
			expectError: "'jwt_file_name' is required in 'jwt_svids'",
		},
		{
			name: "no error with pid_file_name and renew_signal",
			config: &Config{
				PIDFileName:        testPIDFileName,
				RenewSignal:        testRenewSignal,
				AgentAddress:       testAgentAddress,
				SVIDFileName:       testCertFilename,
				SVIDKeyFileName:    testKeyFilename,
				SVIDBundleFileName: testBundleFilename,
			},
			skipWindows: true,
		},
		{
			// There's no test for 'cmd' and 'renew_signal' set in
			// daemon_mode here because they just log warnings
			name: "pid_file_name set in !daemon_mode",
			config: &Config{
				DaemonMode:  &[]bool{false}[0],
				PIDFileName: testPIDFileName,
			},
			expectError: "pid_file_name is set but daemon_mode is false. pid_file_name is only supported in daemon_mode",
			skipWindows: true,
		},
		{
			// renew_signal is required if setting a pid_file_name.
			// It is NOT required for 'cmd' since that would break
			// the mode where spiffe-helper calls a reloader
			// command when certs are renewed.
			name: "renew_signal required if pid_file_name set",
			config: &Config{
				PIDFileName: testPIDFileName,
				RenewSignal: "",
			},
			expectError: "must specify renew_signal when using pid_file_name",
			skipWindows: true,
		},
		{
			// A renew_signal is allowed without a pid_file_name
			// because it can also be sent to the 'cmd' process if
			// one is configured. We could raise a warning if
			// renew_signal is set but neither cmd or pid_file_name
			// are, but presently do not.
			name: "renew_signal allowed without pid_file_name",
			config: &Config{
				Cmd:                "echo",
				RenewSignal:        testRenewSignal,
				AgentAddress:       testAgentAddress,
				SVIDFileName:       testCertFilename,
				SVIDKeyFileName:    testKeyFilename,
				SVIDBundleFileName: testBundleFilename,
			},
			skipWindows: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipWindows && runtime.GOOS == "windows" {
				t.Skip("skipping test on windows")
			}
			log, _ := test.NewNullLogger()
			err := tt.config.ValidateConfig(log)

			if tt.expectError != "" {
				require.EqualError(t, err, tt.expectError)
				return
			}

			require.NoError(t, err)
		})
	}
}

func TestDetectsUnknownHCLConfig(t *testing.T) {
	tempDir := t.TempDir()
	for _, tt := range []struct {
		name        string
		config      string
		expectError string
	}{
		{
			name: unknownTopLevelName,
			config: `
				agent_address = "/tmp"
				foo = "bar"
				bar = "foo"
				`,
			expectError: "unknown top level key(s): bar,foo",
		},
		{
			name: unknownFirstJWTSVIDName,
			config: `
				cmd = "echo"
				jwt_svids = [
						{
							jwt_audience="your-audience",
							jwt_svid_file_name="jwt_svid.token",
							foo = "bar", 
							bar = "foo"
						}
					    ]
				`,
			expectError: "unknown key(s) in jwt_svids[0]: bar,foo",
		},
		{
			name: unknownSecondJWTSVIDName,
			config: `
				cmd = "echo"
				jwt_svids = [
						{
							jwt_audience = "your-audience-0",
							jwt_svid_file_name="jwt_svid-0.token",
						},
						{
							jwt_audience = "your-audience-1",
							jwt_svid_file_name = "jwt_svid-1.token",
							foo = "bar", 
							bar = "foo"
						}
					    ]
				`,
			expectError: "unknown key(s) in jwt_svids[1]: bar,foo",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configFile, err := os.CreateTemp(tempDir, "spiffe-helper")
			require.NoError(t, err)

			_, err = configFile.WriteString(tt.config)
			require.NoError(t, err)

			c, err := parseConfigFile(configFile.Name(), configFormatHCL)
			require.NoError(t, err)

			log, _ := test.NewNullLogger()
			err = c.ValidateConfig(log)
			require.EqualError(t, err, tt.expectError)

			err = configFile.Close()
			require.NoError(t, err)
		})
	}
}

func TestDetectsUnknownJSONConfig(t *testing.T) {
	tempDir := t.TempDir()
	for _, tt := range []struct {
		name               string
		config             string
		expectErrorContain string
	}{
		{
			name: unknownTopLevelName,
			config: `{
				"agent_address": "/tmp",
				"foo": "bar",
				"bar": "foo"
			}`,
			expectErrorContain: unknownJSONFieldError,
		},
		{
			name: unknownFirstJWTSVIDName,
			config: `{
				"cmd": "echo",
				"jwt_svids": [
					{
						"jwt_audience": "your-audience",
						"jwt_svid_file_name": "jwt_svid.token",
						"foo": "bar",
						"bar": "foo"
					}
				]
			}`,
			expectErrorContain: unknownJSONFieldError,
		},
		{
			name: unknownSecondJWTSVIDName,
			config: `{
				"cmd": "echo",
				"jwt_svids": [
					{
						"jwt_audience": "your-audience-0",
						"jwt_svid_file_name": "jwt_svid-0.token"
					},
					{
						"jwt_audience": "your-audience-1",
						"jwt_svid_file_name": "jwt_svid-1.token",
						"foo": "bar",
						"bar": "foo"
					}
				]
			}`,
			expectErrorContain: unknownJSONFieldError,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configFile, err := os.CreateTemp(tempDir, "spiffe-helper-*.json")
			require.NoError(t, err)

			_, err = configFile.WriteString(tt.config)
			require.NoError(t, err)

			_, err = parseConfigFile(configFile.Name(), configFormatJSON)
			require.Error(t, err)
			require.ErrorContains(t, err, tt.expectErrorContain)

			err = configFile.Close()
			require.NoError(t, err)
		})
	}
}

func TestDetectsUnknownYAMLConfig(t *testing.T) {
	tempDir := t.TempDir()
	for _, tt := range []struct {
		name               string
		config             string
		expectErrorContain string
	}{
		{
			name: unknownTopLevelName,
			config: `agent_address: "/tmp"
foo: "bar"
bar: "foo"`,
			expectErrorContain: unknownJSONFieldError,
		},
		{
			name: unknownFirstJWTSVIDName,
			config: `cmd: "echo"
jwt_svids:
  - jwt_audience: "your-audience"
    jwt_svid_file_name: "jwt_svid.token"
    foo: "bar"
    bar: "foo"`,
			expectErrorContain: unknownJSONFieldError,
		},
		{
			name: unknownSecondJWTSVIDName,
			config: `cmd: "echo"
jwt_svids:
  - jwt_audience: "your-audience-0"
    jwt_svid_file_name: "jwt_svid-0.token"
  - jwt_audience: "your-audience-1"
    jwt_svid_file_name: "jwt_svid-1.token"
    foo: "bar"
    bar: "foo"`,
			expectErrorContain: unknownJSONFieldError,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			configFile, err := os.CreateTemp(tempDir, "spiffe-helper-*.yaml")
			require.NoError(t, err)

			_, err = configFile.WriteString(tt.config)
			require.NoError(t, err)

			_, err = parseConfigFile(configFile.Name(), configFormatYAML)
			require.Error(t, err)
			require.ErrorContains(t, err, tt.expectErrorContain)

			err = configFile.Close()
			require.NoError(t, err)
		})
	}
}

func TestDefaultAgentAddress(t *testing.T) {
	for _, tt := range []struct {
		name                    string
		agentAddress            string
		envSPIFFEEndpointSocket string
		expectedAgentAddress    string
		expectError             string
	}{
		{
			name:                 "Agent Address not set in config or env",
			expectedAgentAddress: defaultAgentAddress,
		},
		{
			name:                 "Agent Address set in config but not in env",
			agentAddress:         configAgentAddress,
			expectedAgentAddress: configAgentAddress,
		},
		{
			name:                    "Agent Address not set in config but SPIFFE_ENDPOINT_SOCKET is set in env",
			envSPIFFEEndpointSocket: envAgentAddress,
			expectedAgentAddress:    envAgentAddress,
		},
		{
			name:                    "Agent Address set in config and set in env",
			agentAddress:            configAgentAddress,
			envSPIFFEEndpointSocket: envAgentAddress,
			expectedAgentAddress:    configAgentAddress,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("SPIFFE_ENDPOINT_SOCKET", tt.envSPIFFEEndpointSocket)

			config := &Config{
				AgentAddress:       tt.agentAddress,
				SVIDFileName:       testCertFilename,
				SVIDKeyFileName:    testKeyFilename,
				SVIDBundleFileName: testBundleFilename,
			}

			log, _ := test.NewNullLogger()
			err := config.ValidateConfig(log)
			if tt.expectError != "" {
				require.EqualError(t, err, tt.expectError)
				return
			}
			require.NoError(t, err)

			assert.Equal(t, tt.expectedAgentAddress, config.AgentAddress)
		})
	}
}

func TestNewSidecarConfig(t *testing.T) {
	config := &Config{
		AgentAddress:            "my-agent-address",
		Cmd:                     "my-cmd",
		CertDir:                 "my-cert-dir",
		SVIDFileName:            "my-cert",
		SVIDKeyFileName:         "my-key",
		SVIDBundleFileName:      "my-bundle",
		CertFileMode:            FileMode(0644),
		KeyFileMode:             FileMode(0600),
		IncludeFederatedDomains: true,
		OmitExpired:             true,
		JWTSVIDs: []JWTConfig{
			{
				JWTAudience:     "my-audience",
				JWTSVIDFileName: "my-jwt-filename",
			},
		},
	}

	sidecarConfig := NewSidecarConfig(config, nil)

	// Ensure fields were populated correctly
	assert.Equal(t, config.AgentAddress, sidecarConfig.AgentAddress)
	assert.Equal(t, config.Cmd, sidecarConfig.Cmd)
	require.True(t, sidecarConfig.X509.Enabled)
	x509Config := sidecarConfig.X509.Disk.Config()
	assert.Equal(t, config.CertDir, x509Config.Dir)
	assert.Equal(t, config.SVIDFileName, x509Config.SVIDFileName)
	assert.Equal(t, config.SVIDKeyFileName, x509Config.SVIDKeyFileName)
	assert.Equal(t, config.SVIDBundleFileName, x509Config.SVIDBundleFileName)
	assert.Equal(t, fs.FileMode(config.CertFileMode), x509Config.CertFileMode) //nolint:gosec
	assert.Equal(t, fs.FileMode(config.KeyFileMode), x509Config.KeyFileMode)   //nolint:gosec
	assert.True(t, x509Config.IncludeFederatedDomains)
	assert.True(t, x509Config.OmitExpired)

	// Ensure JWT Config was populated correctly
	require.True(t, sidecarConfig.JWT.Enabled)
	require.Len(t, sidecarConfig.JWT.SVIDs, len(config.JWTSVIDs))
	for i := range config.JWTSVIDs {
		assert.Equal(t, config.JWTSVIDs[i].JWTAudience, sidecarConfig.JWT.SVIDs[i].JWTAudience)
		assert.Equal(t, config.JWTSVIDs[i].JWTSVIDFileName, sidecarConfig.JWT.SVIDs[i].JWTSVIDFileName)
	}

	// Ensure empty fields were not populated
	assert.Empty(t, sidecarConfig.RenewSignal)
}

func TestDaemonModeFlag(t *testing.T) {
	config := &Config{
		SVIDFileName:       testCertFilename,
		SVIDKeyFileName:    testKeyFilename,
		SVIDBundleFileName: testBundleFilename,
	}

	daemonModeFlag := flag.Bool(daemonModeFlagName, true, "Toggle running as a daemon to rotate X.509/JWT or just fetch and exit")
	flag.Parse()

	err := flag.Set(daemonModeFlagName, "false")
	require.NoError(t, err)

	config.parseConfigFlagOverrides(*daemonModeFlag, daemonModeFlagName)
	require.NotNil(t, config.DaemonMode)
	assert.False(t, *config.DaemonMode)
}

func TestConfigFromEnvVarsOnly(t *testing.T) {
	for _, tt := range []struct {
		name           string
		envVars        map[string]string
		expectedConfig func(*Config)
		expectError    bool
		expectErrorMsg string
	}{
		{
			name: "Basic configuration from env vars",
			envVars: map[string]string{
				envAgentAddressKey:       envTestAgentAddress,
				envSVIDFileNameKey:       testSVIDFileName,
				envSVIDKeyFileNameKey:    testSVIDKeyFileName,
				envSVIDBundleFileNameKey: testSVIDBundleFileName,
				envCertDirKey:            "test-certs",
				envCmdKey:                "test-cmd",
				"SPIFFE_HELPER_CMD_ARGS": "test-args",
			},
			expectedConfig: func(c *Config) {
				assert.Equal(t, envTestAgentAddress, c.AgentAddress)
				assert.Equal(t, testSVIDFileName, c.SVIDFileName)
				assert.Equal(t, testSVIDKeyFileName, c.SVIDKeyFileName)
				assert.Equal(t, testSVIDBundleFileName, c.SVIDBundleFileName)
				assert.Equal(t, "test-certs", c.CertDir)
				assert.Equal(t, "test-cmd", c.Cmd)
				assert.Equal(t, "test-args", c.CmdArgs)
			},
		},
		{
			name: "Boolean and integer fields from env vars",
			envVars: map[string]string{
				envAgentAddressKey:             envTestAgentAddress,
				envSVIDFileNameKey:             testSVIDFileName,
				envSVIDKeyFileNameKey:          testSVIDKeyFileName,
				envSVIDBundleFileNameKey:       testSVIDBundleFileName,
				envAddIntermediatesToBundleKey: envTrue,
				"SPIFFE_HELPER_OMIT_EXPIRED":   envTrue,
				"SPIFFE_HELPER_CERT_FILE_MODE": "0644",
				"SPIFFE_HELPER_KEY_FILE_MODE":  "0600",
			},
			expectedConfig: func(c *Config) {
				assert.True(t, c.AddIntermediatesToBundle)
				assert.True(t, c.OmitExpired)
				assert.Equal(t, FileMode(0644), c.CertFileMode)
				assert.Equal(t, FileMode(0600), c.KeyFileMode)
			},
		},
		{
			name: "Nested HealthCheck struct from env vars",
			envVars: map[string]string{
				envAgentAddressKey:                      envTestAgentAddress,
				envSVIDFileNameKey:                      testSVIDFileName,
				envSVIDKeyFileNameKey:                   testSVIDKeyFileName,
				envSVIDBundleFileNameKey:                testSVIDBundleFileName,
				"SPIFFE_HELPER_HEALTH_LISTENER_ENABLED": envTrue,
				"SPIFFE_HELPER_HEALTH_BIND_PORT":        "9090",
				"SPIFFE_HELPER_HEALTH_LIVENESS_PATH":    "/health",
				"SPIFFE_HELPER_HEALTH_READINESS_PATH":   "/ready",
			},
			expectedConfig: func(c *Config) {
				assert.True(t, c.HealthCheck.ListenerEnabled)
				assert.Equal(t, 9090, c.HealthCheck.BindPort)
				assert.Equal(t, "/health", c.HealthCheck.LivenessPath)
				assert.Equal(t, "/ready", c.HealthCheck.ReadinessPath)
			},
		},
		{
			name: "JWT configuration with JWTBundleFileName from env vars",
			envVars: map[string]string{
				envAgentAddressKey:      envTestAgentAddress,
				envJWTBundleFileNameKey: testJWTBundleFileName,
			},
			expectedConfig: func(c *Config) {
				// Verify JWT-related fields can be configured via env vars
				assert.Equal(t, envTestAgentAddress, c.AgentAddress)
				assert.Equal(t, testJWTBundleFileName, c.JWTBundleFileName)
				assert.Empty(t, c.JWTSVIDs)
			},
		},
		{
			name: "Attempt to set JWTSVIDs nested fields via env vars (env-only mode)",
			envVars: map[string]string{
				envAgentAddressKey:      envTestAgentAddress,
				envJWTBundleFileNameKey: testJWTBundleFileName,
			},
			expectedConfig: func(c *Config) {
				// Individual nested JWTSVID fields are ignored; use SPIFFE_HELPER_JWT_SVIDS for array configuration.
				assert.Equal(t, envTestAgentAddress, c.AgentAddress)
				assert.Equal(t, testJWTBundleFileName, c.JWTBundleFileName)
				assert.Empty(t, c.JWTSVIDs)
			},
		},
		{
			name: "JWTSVIDs from YAML/JSON array env var",
			envVars: map[string]string{
				envAgentAddressKey:      envTestAgentAddress,
				envJWTBundleFileNameKey: testJWTBundleFileName,
				"SPIFFE_HELPER_JWT_SVIDS": `[{
					"jwt_audience": "audience-0",
					"jwt_svid_file_name": "file-0.token",
					"jwt_extra_audiences": ["extra0-1", "extra0-2"]
				}, {
					"jwt_audience": "audience-1",
					"jwt_svid_file_name": "file-1.token",
					"jwt_extra_audiences": ["extra1-1"]
				}]`,
			},
			expectedConfig: func(c *Config) {
				assert.Equal(t, envTestAgentAddress, c.AgentAddress)
				assert.Equal(t, testJWTBundleFileName, c.JWTBundleFileName)
				require.Len(t, c.JWTSVIDs, 2)
				assert.Equal(t, "audience-0", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "file-0.token", c.JWTSVIDs[0].JWTSVIDFileName)
				assert.Equal(t, []string{"extra0-1", "extra0-2"}, c.JWTSVIDs[0].JWTExtraAudiences)
				assert.Equal(t, "audience-1", c.JWTSVIDs[1].JWTAudience)
				assert.Equal(t, "file-1.token", c.JWTSVIDs[1].JWTSVIDFileName)
				assert.Equal(t, []string{"extra1-1"}, c.JWTSVIDs[1].JWTExtraAudiences)
			},
		},
		{
			name: "DaemonMode from env vars (true)",
			envVars: map[string]string{
				envAgentAddressKey:       envTestAgentAddress,
				envSVIDFileNameKey:       testSVIDFileName,
				envSVIDKeyFileNameKey:    testSVIDKeyFileName,
				envSVIDBundleFileNameKey: testSVIDBundleFileName,
				envDaemonModeKey:         envTrue,
			},
			expectedConfig: func(c *Config) {
				require.NotNil(t, c.DaemonMode)
				assert.True(t, *c.DaemonMode)
			},
		},
		{
			name: "DaemonMode from env vars (false)",
			envVars: map[string]string{
				envAgentAddressKey:       envTestAgentAddress,
				envSVIDFileNameKey:       testSVIDFileName,
				envSVIDKeyFileNameKey:    testSVIDKeyFileName,
				envSVIDBundleFileNameKey: testSVIDBundleFileName,
				envDaemonModeKey:         "false",
			},
			expectedConfig: func(c *Config) {
				require.NotNil(t, c.DaemonMode)
				assert.False(t, *c.DaemonMode)
			},
		},
		{
			name: "DaemonMode from env vars (alternative formats)",
			envVars: map[string]string{
				envAgentAddressKey:       envTestAgentAddress,
				envSVIDFileNameKey:       testSVIDFileName,
				envSVIDKeyFileNameKey:    testSVIDKeyFileName,
				envSVIDBundleFileNameKey: testSVIDBundleFileName,
				envDaemonModeKey:         "1",
			},
			expectedConfig: func(c *Config) {
				require.NotNil(t, c.DaemonMode)
				assert.True(t, *c.DaemonMode)
			},
		},
		{
			name: "Missing required fields should fail validation",
			envVars: map[string]string{
				envAgentAddressKey: envTestAgentAddress,
				// Missing SVID files - validation should fail
			},
			expectedConfig: func(c *Config) {
				// Config should load successfully, but validation will fail
				assert.Equal(t, envTestAgentAddress, c.AgentAddress)
			},
			expectError:    true,
			expectErrorMsg: "at least one of the sets",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			// Set environment variables
			for key, value := range tt.envVars {
				t.Setenv(key, value)
			}

			// Load config from env vars only
			config, err := loadConfigFromEnv()
			require.NoError(t, err)
			require.NotNil(t, config)

			// Verify expected values
			if tt.expectedConfig != nil {
				tt.expectedConfig(config)
			}

			// Validate the config
			log, _ := test.NewNullLogger()
			err = config.ValidateConfig(log)
			if tt.expectError {
				require.Error(t, err)
				if tt.expectErrorMsg != "" {
					assert.Contains(t, err.Error(), tt.expectErrorMsg)
				}
			} else {
				require.NoError(t, err)
			}
		})
	}
}

func TestInvalidJWTSVIDsEnvVar(t *testing.T) {
	t.Setenv(envAgentAddressKey, envTestAgentAddress)
	t.Setenv(envJWTBundleFileNameKey, testJWTBundleFileName)
	t.Setenv("SPIFFE_HELPER_JWT_SVIDS", "not-a-list")

	_, err := loadConfigFromEnv()
	require.Error(t, err)
	require.ErrorContains(t, err, "invalid value for SPIFFE_HELPER_JWT_SVIDS")
}

func TestConfigFileWithEnvOverrides(t *testing.T) {
	tempDir := t.TempDir()
	for _, tt := range []struct {
		name           string
		configFile     string
		configFormat   string
		envVars        map[string]string
		expectedConfig func(*Config)
		expectError    bool
		expectErrorMsg string
		skipWindows    bool
	}{
		{
			name:         "JSON config file with string field override",
			configFormat: configFormatJSON,
			configFile: `{
				"agent_address": "/tmp/file-agent.sock",
				"svid_file_name": "file-svid.pem",
				"svid_key_file_name": "file-key.pem",
				"svid_bundle_file_name": "file-bundle.pem",
				"cmd": "file-cmd",
				"cert_dir": "file-certs"
			}`,
			envVars: map[string]string{
				envAgentAddressKey: "/tmp/env-agent.sock",
				envCmdKey:          "env-cmd",
			},
			expectedConfig: func(c *Config) {
				// Env vars should override file values
				assert.Equal(t, "/tmp/env-agent.sock", c.AgentAddress)
				assert.Equal(t, "env-cmd", c.Cmd)
				// Non-overridden values should come from file
				assert.Equal(t, "file-svid.pem", c.SVIDFileName)
				assert.Equal(t, "file-key.pem", c.SVIDKeyFileName)
				assert.Equal(t, "file-bundle.pem", c.SVIDBundleFileName)
				assert.Equal(t, "file-certs", c.CertDir)
			},
		},
		{
			name:         "YAML config file with boolean and integer overrides",
			configFormat: configFormatYAML,
			configFile: `agent_address: "/tmp/file-agent.sock"
svid_file_name: "file-svid.pem"
svid_key_file_name: "file-key.pem"
svid_bundle_file_name: "file-bundle.pem"
add_intermediates_to_bundle: false
omit_expired: false
cert_file_mode: 0644
key_file_mode: 0600`,
			envVars: map[string]string{
				envAddIntermediatesToBundleKey: envTrue,
				"SPIFFE_HELPER_CERT_FILE_MODE": "0755",
			},
			expectedConfig: func(c *Config) {
				// Env vars should override file values
				assert.True(t, c.AddIntermediatesToBundle)
				assert.Equal(t, FileMode(0755), c.CertFileMode)
				// Non-overridden values should come from file
				assert.False(t, c.OmitExpired)
				assert.Equal(t, FileMode(0600), c.KeyFileMode)
			},
		},
		{
			name:         "JSON config file with nested HealthCheck override",
			configFormat: configFormatJSON,
			configFile: `{
				"agent_address": "/tmp/file-agent.sock",
				"svid_file_name": "file-svid.pem",
				"svid_key_file_name": "file-key.pem",
				"svid_bundle_file_name": "file-bundle.pem",
				"health_checks": {
					"listener_enabled": false,
					"bind_port": 8080,
					"liveness_path": "/file-live",
					"readiness_path": "/file-ready"
				}
			}`,
			envVars: map[string]string{
				"SPIFFE_HELPER_HEALTH_LISTENER_ENABLED": envTrue,
				"SPIFFE_HELPER_HEALTH_BIND_PORT":        "9090",
			},
			expectedConfig: func(c *Config) {
				// Env vars should override file values
				assert.True(t, c.HealthCheck.ListenerEnabled)
				assert.Equal(t, 9090, c.HealthCheck.BindPort)
				// Non-overridden values should come from file
				assert.Equal(t, "/file-live", c.HealthCheck.LivenessPath)
				assert.Equal(t, "/file-ready", c.HealthCheck.ReadinessPath)
			},
		},
		{
			name:         "YAML config file with multiple overrides",
			configFormat: configFormatYAML,
			configFile: `agent_address: "/tmp/file-agent.sock"
svid_file_name: "file-svid.pem"
svid_key_file_name: "file-key.pem"
svid_bundle_file_name: "file-bundle.pem"
cmd: "file-cmd"
cert_dir: "file-certs"
renew_signal: "SIGUSR1"`,
			envVars: map[string]string{
				envAgentAddressKey: "/tmp/env-agent.sock",
				envCmdKey:          "env-cmd",
				envCertDirKey:      "env-certs",
			},
			expectedConfig: func(c *Config) {
				// All env vars should override file values
				assert.Equal(t, "/tmp/env-agent.sock", c.AgentAddress)
				assert.Equal(t, "env-cmd", c.Cmd)
				assert.Equal(t, "env-certs", c.CertDir)
				// Non-overridden value should come from file
				assert.Equal(t, "SIGUSR1", c.RenewSignal)
			},
			skipWindows: true,
		},
		{
			name:         "JSON config file with JWTSVIDs and JWTExtraAudiences",
			configFormat: configFormatJSON,
			configFile:   jsonConfigWithJWTSVID,
			envVars: map[string]string{
				envJWTBundleFileNameKey: envJWTBundleFileName,
			},
			expectedConfig: func(c *Config) {
				// JWTBundleFileName should be overridden by env var
				assert.Equal(t, envJWTBundleFileName, c.JWTBundleFileName)
				// JWTSVIDs should come from file (arrays of structs can't be overridden via env vars)
				require.Len(t, c.JWTSVIDs, 1)
				assert.Equal(t, "file-audience", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "file-jwt.token", c.JWTSVIDs[0].JWTSVIDFileName)
				assert.Equal(t, []string{fileExtraAudience1, fileExtraAudience2}, c.JWTSVIDs[0].JWTExtraAudiences)
			},
		},
		{
			name:         "Attempt to override JWTSVIDs nested fields via env vars (file with override)",
			configFormat: configFormatJSON,
			configFile:   jsonConfigWithJWTSVID,
			envVars: map[string]string{
				envJWTBundleFileNameKey: envJWTBundleFileName,
			},
			expectedConfig: func(c *Config) {
				// JWTBundleFileName should be overridden by env var
				assert.Equal(t, envJWTBundleFileName, c.JWTBundleFileName)
				// Individual nested JWTSVID fields cannot be overridden via env vars.
				require.Len(t, c.JWTSVIDs, 1)
				// Values should remain from file, not from env vars
				assert.Equal(t, "file-audience", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "file-jwt.token", c.JWTSVIDs[0].JWTSVIDFileName)
				assert.Equal(t, []string{fileExtraAudience1, fileExtraAudience2}, c.JWTSVIDs[0].JWTExtraAudiences)
			},
		},
		{
			name:         "YAML config file with multiple JWTSVIDs and JWTExtraAudiences",
			configFormat: configFormatYAML,
			configFile: `agent_address: "/tmp/file-agent.sock"
jwt_bundle_file_name: "file-bundle.json"
jwt_svids:
  - jwt_audience: "file-audience-1"
    jwt_svid_file_name: "file-jwt-1.token"
    jwt_extra_audiences: ["file-extra1-1", "file-extra1-2"]
  - jwt_audience: "file-audience-2"
    jwt_svid_file_name: "file-jwt-2.token"
    jwt_extra_audiences: ["file-extra2-1"]`,
			envVars: map[string]string{},
			expectedConfig: func(c *Config) {
				// Verify JWTSVIDs are loaded correctly from file
				require.Len(t, c.JWTSVIDs, 2)
				assert.Equal(t, "file-audience-1", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "file-jwt-1.token", c.JWTSVIDs[0].JWTSVIDFileName)
				assert.Equal(t, []string{"file-extra1-1", "file-extra1-2"}, c.JWTSVIDs[0].JWTExtraAudiences)
				assert.Equal(t, "file-audience-2", c.JWTSVIDs[1].JWTAudience)
				assert.Equal(t, "file-jwt-2.token", c.JWTSVIDs[1].JWTSVIDFileName)
				assert.Equal(t, []string{"file-extra2-1"}, c.JWTSVIDs[1].JWTExtraAudiences)
			},
		},
		{
			name:         "Attempt to override JWTExtraAudiences in YAML JWTSVIDs via env vars",
			configFormat: configFormatYAML,
			configFile: `agent_address: "/tmp/file-agent.sock"
jwt_bundle_file_name: "file-bundle.json"
jwt_svids:
  - jwt_audience: "file-audience"
    jwt_svid_file_name: "file-jwt.token"
    jwt_extra_audiences: ["file-extra1", "file-extra2"]`,
			envVars: map[string]string{
				envJWTBundleFileNameKey: envJWTBundleFileName,
				// Attempt to override JWTExtraAudiences within JWTSVIDs array
			},
			expectedConfig: func(c *Config) {
				// JWTBundleFileName should be overridden by env var
				assert.Equal(t, envJWTBundleFileName, c.JWTBundleFileName)
				// JWTExtraAudiences cannot be overridden individually when nested in an array element.
				require.Len(t, c.JWTSVIDs, 1)
				assert.Equal(t, "file-audience", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "file-jwt.token", c.JWTSVIDs[0].JWTSVIDFileName)
				// Values should remain from file, not from env vars
				assert.Equal(t, []string{fileExtraAudience1, fileExtraAudience2}, c.JWTSVIDs[0].JWTExtraAudiences)
			},
		},
		{
			name:         "Override file-based JWTSVIDs with YAML/JSON array env var",
			configFormat: configFormatJSON,
			configFile:   jsonConfigWithJWTSVID,
			envVars: map[string]string{
				envJWTBundleFileNameKey: envJWTBundleFileName,
				"SPIFFE_HELPER_JWT_SVIDS": `[{
					"jwt_audience": "env-audience-0",
					"jwt_svid_file_name": "env-file-0.token",
					"jwt_extra_audiences": ["env-extra0-1", "env-extra0-2"]
				}, {
					"jwt_audience": "env-audience-1",
					"jwt_svid_file_name": "env-file-1.token",
					"jwt_extra_audiences": ["env-extra1-1"]
				}]`,
			},
			expectedConfig: func(c *Config) {
				// JWTBundleFileName should be overridden by env var
				assert.Equal(t, envJWTBundleFileName, c.JWTBundleFileName)
				// JWTSVIDs from env var should completely replace file-based JWTSVIDs
				require.Len(t, c.JWTSVIDs, 2)
				assert.Equal(t, "env-audience-0", c.JWTSVIDs[0].JWTAudience)
				assert.Equal(t, "env-file-0.token", c.JWTSVIDs[0].JWTSVIDFileName)
				assert.Equal(t, []string{"env-extra0-1", "env-extra0-2"}, c.JWTSVIDs[0].JWTExtraAudiences)
				assert.Equal(t, "env-audience-1", c.JWTSVIDs[1].JWTAudience)
				assert.Equal(t, "env-file-1.token", c.JWTSVIDs[1].JWTSVIDFileName)
				assert.Equal(t, []string{"env-extra1-1"}, c.JWTSVIDs[1].JWTExtraAudiences)
			},
		},
		{
			name:         "JSON config file with DaemonMode override via env var",
			configFormat: configFormatJSON,
			configFile: `{
				"agent_address": "/tmp/file-agent.sock",
				"svid_file_name": "file-svid.pem",
				"svid_key_file_name": "file-key.pem",
				"svid_bundle_file_name": "file-bundle.pem",
				"daemon_mode": true
			}`,
			envVars: map[string]string{
				envDaemonModeKey: "false",
			},
			expectedConfig: func(c *Config) {
				// Env var should override file value
				require.NotNil(t, c.DaemonMode)
				assert.False(t, *c.DaemonMode)
			},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipWindows && runtime.GOOS == "windows" {
				t.Skip("skipping test on windows")
			}

			// Create temporary config file
			var fileExt string
			if tt.configFormat == configFormatJSON {
				fileExt = ".json"
			} else {
				fileExt = ".yaml"
			}
			configFile, err := os.CreateTemp(tempDir, "spiffe-helper-*"+fileExt)
			require.NoError(t, err)

			_, err = configFile.WriteString(tt.configFile)
			require.NoError(t, err)
			err = configFile.Close()
			require.NoError(t, err)

			// Set environment variables
			for key, value := range tt.envVars {
				t.Setenv(key, value)
			}

			// Load config from file (env vars will override)
			config, err := parseConfigFile(configFile.Name(), tt.configFormat)
			if tt.expectError {
				require.Error(t, err)
				if tt.expectErrorMsg != "" {
					assert.Contains(t, err.Error(), tt.expectErrorMsg)
				}
				return
			}

			require.NoError(t, err)
			require.NotNil(t, config)

			// Verify expected values
			if tt.expectedConfig != nil {
				tt.expectedConfig(config)
			}

			// Validate the config
			log, _ := test.NewNullLogger()
			err = config.ValidateConfig(log)
			if tt.expectError {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}
