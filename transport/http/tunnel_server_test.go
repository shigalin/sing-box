package http

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"

	"github.com/sagernet/sing/common/auth"

	"github.com/stretchr/testify/require"
)

func TestAuthenticateNilAuthenticatorIgnoresUserContext(t *testing.T) {
	type grantKey struct{}
	server := NewServer(ServerOptions{
		LoadAuthenticator: func() *auth.Authenticator { return nil },
		UserContext: func(ctx context.Context, user string) context.Context {
			return context.WithValue(ctx, grantKey{}, user)
		},
	})
	req, err := http.NewRequest(http.MethodConnect, "http://example.com:443", nil)
	require.NoError(t, err)
	req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("alice:secret")))

	gotCtx, err := server.authenticate(context.Background(), req, "Proxy-Authorization")
	require.NoError(t, err)
	require.Nil(t, gotCtx.Value(grantKey{}))

	// Positive control: with a live authenticator, userContext is preserved.
	authServer := NewServer(ServerOptions{
		LoadAuthenticator: func() *auth.Authenticator {
			return auth.NewAuthenticator([]auth.User{{Username: "alice", Password: "secret"}})
		},
		UserContext: func(ctx context.Context, user string) context.Context {
			return context.WithValue(ctx, grantKey{}, user)
		},
	})
	gotCtx, err = authServer.authenticate(context.Background(), req, "Proxy-Authorization")
	require.NoError(t, err)
	require.Equal(t, "alice", gotCtx.Value(grantKey{}))
}
