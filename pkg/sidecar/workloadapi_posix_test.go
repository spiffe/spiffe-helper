//go:build !windows
// +build !windows

package sidecar

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"os"
	"path"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v3"
	"github.com/go-jose/go-jose/v3/jwt"
	"github.com/sirupsen/logrus/hooks/test"
	"github.com/spiffe/go-spiffe/v2/bundle/jwtbundle"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/spiffe-helper/pkg/disk"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// fakeJWTWorkloadAPI is a minimal Workload API server that serves a JWT
// bundle and mints JWT-SVIDs for whatever audiences are requested.
type fakeJWTWorkloadAPI struct {
	workload.UnimplementedSpiffeWorkloadAPIServer

	td       spiffeid.TrustDomain
	key      *ecdsa.PrivateKey
	mu       sync.Mutex
	requests [][]string
}

func (f *fakeJWTWorkloadAPI) FetchJWTSVID(_ context.Context, req *workload.JWTSVIDRequest) (*workload.JWTSVIDResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req.Audience)
	f.mu.Unlock()

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       jose.JSONWebKey{Key: f.key, KeyID: "kid"},
	}, new(jose.SignerOptions).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	token, err := jwt.Signed(signer).Claims(jwt.Claims{
		Subject:  "spiffe://" + f.td.Name() + "/workload",
		Audience: req.Audience,
		Expiry:   jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt: jwt.NewNumericDate(time.Now()),
	}).CompactSerialize()
	if err != nil {
		return nil, err
	}

	return &workload.JWTSVIDResponse{
		Svids: []*workload.JWTSVID{{SpiffeId: "spiffe://" + f.td.Name() + "/workload", Svid: token}},
	}, nil
}

func (f *fakeJWTWorkloadAPI) FetchJWTBundles(_ *workload.JWTBundlesRequest, stream grpc.ServerStreamingServer[workload.JWTBundlesResponse]) error {
	bundle := jwtbundle.New(f.td)
	if err := bundle.AddJWTAuthority("kid", f.key.Public()); err != nil {
		return err
	}
	bundleBytes, err := bundle.Marshal()
	if err != nil {
		return err
	}
	if err := stream.Send(&workload.JWTBundlesResponse{
		Bundles: map[string][]byte{f.td.IDString(): bundleBytes},
	}); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (f *fakeJWTWorkloadAPI) audienceRequests() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]string(nil), f.requests...)
}

func startFakeJWTWorkloadAPI(t *testing.T) (*fakeJWTWorkloadAPI, string) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Keep the socket path short to stay within the unix socket path limit.
	dir, err := os.MkdirTemp("", "sh-wl")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socketPath := path.Join(dir, "api.sock")

	listener, err := net.Listen("unix", socketPath)
	require.NoError(t, err)

	fake := &fakeJWTWorkloadAPI{
		td:  spiffeid.RequireTrustDomainFromString("example.test"),
		key: key,
	}
	server := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(server, fake)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)

	return fake, socketPath
}

// TestSidecar_RunJWTSVIDExtraAudiences checks that one-shot mode (Run)
// requests JWT-SVIDs with the configured extra audiences, the same as daemon
// mode does.
func TestSidecar_RunJWTSVIDExtraAudiences(t *testing.T) {
	fake, socketPath := startFakeJWTWorkloadAPI(t)

	log, _ := test.NewNullLogger()
	certDir := t.TempDir()
	config := &Config{
		AgentAddress: socketPath,
		Log:          log,
		JWT: JWTConfig{
			Enabled: true,
			Disk: disk.NewJWT(disk.JWTConfig{
				Dir:          certDir,
				SVIDFileMode: os.FileMode(0600),
			}),
			SVIDs: []JWTSVIDConfig{{
				JWTAudience:       testJWTAudience,
				JWTExtraAudiences: []string{"extra-1", "extra-2"},
				JWTSVIDFileName:   testJWTSVIDFileName,
			}},
		},
	}

	s, err := New(config)
	require.NoError(t, err)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, s.Run(ctx))

	expectedAudience := []string{testJWTAudience, "extra-1", "extra-2"}
	require.Equal(t, [][]string{expectedAudience}, fake.audienceRequests())

	token, err := os.ReadFile(path.Join(certDir, testJWTSVIDFileName))
	require.NoError(t, err)
	svid, err := jwtsvid.ParseInsecure(string(token), expectedAudience)
	require.NoError(t, err)
	require.ElementsMatch(t, expectedAudience, svid.Audience)
}
