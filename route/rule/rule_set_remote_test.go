package rule_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/httpclient"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestRemoteRuleSetCloseReleasesDedicatedTransport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":2,"rules":[{"domain":["example.com"]}]}`))
	}))
	defer srv.Close()

	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), outbound.NewManager(nil, nil, option.OutboundReference{Tag: ""}))
	logger := log.NewNOPFactory().Logger()
	clients := httpclient.NewManager(ctx, logger, nil, "")
	ctx = service.ContextWith[adapter.HTTPClientManager](ctx, clients)

	tmpFile := t.TempDir() + "/initial.json"
	require.NoError(t, os.WriteFile(tmpFile, []byte(`{"version":2,"rules":[{"domain":["example.com"]}]}`), 0o600))

	rs, err := rule.NewRemoteRuleSet(ctx, logger, "test-set", option.RuleSet{
		Type:   C.RuleSetTypeRemote,
		Format: C.RuleSetFormatSource,
		RemoteOptions: option.RemoteRuleSet{
			URL:         srv.URL,
			InitialPath: tmpFile,
			HTTPClient: &option.HTTPClientOptions{
				DialerOptions: option.DialerOptions{
					Detour: option.OutboundReference{Tag: "ruleset-out"},
				},
			},
		},
	})
	require.NoError(t, err)
	startCtx := adapter.NewHTTPStartContext()
	require.NoError(t, rs.StartContext(ctx, startCtx))
	refs, _ := clients.References()
	require.Equal(t, []string{"ruleset-out"}, refs)

	require.NoError(t, rs.Close())
	refs, _ = clients.References()
	require.Empty(t, refs)
}
