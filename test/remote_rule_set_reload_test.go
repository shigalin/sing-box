package main

import (
	"context"
	"crypto/sha256"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRouterUpdateRulesDNSHeldRemoteReload(t *testing.T) {
	const (
		tag           = "shared"
		refreshDomain = "refresh.example"
	)
	var allowRefresh, refreshReplacement, stallOriginal, originalStalled atomic.Bool
	var oldRefreshNotModified atomic.Int32
	domains := func(domain string) string {
		return `{"version":1,"rules":[{"domain":["` + domain + `"]}]}`
	}
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		etag, domain := "old-initial", "initial.example"
		switch r.URL.Path {
		case "/replacement":
			etag, domain = "replacement", "replacement.example"
			if refreshReplacement.Load() {
				etag, domain = "replacement-updated", "replacement-updated.example"
			}
		case "/route-only":
			etag, domain = "route-only", "route-only.example"
		default:
			if stallOriginal.Load() {
				originalStalled.Store(true)
				<-r.Context().Done()
				return
			}
			if allowRefresh.Load() {
				etag, domain = "old-refreshed", refreshDomain
			}
		}
		w.Header().Set("ETag", etag)
		if r.Header.Get("If-None-Match") == etag {
			if etag == "old-refreshed" {
				oldRefreshNotModified.Add(1)
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
		content := domains(domain)
		if r.URL.Path == "/route-only" {
			content = `{"version":1,"rules":[{"ip_cidr":["198.51.100.0/24"]}]}`
		}
		_, _ = io.WriteString(w, content)
	}))
	t.Cleanup(source.Close)
	remoteRuleSet := func(path string) option.RuleSet {
		return option.RuleSet{
			Type: C.RuleSetTypeRemote, Tag: []string{tag}, Format: C.RuleSetFormatSource,
			RemoteOptions: option.RemoteRuleSet{URL: source.URL + path, UpdateInterval: badoption.Duration(60 * time.Millisecond)},
		}
	}
	dnsOptions := dnsRuleSetOptions(tag)
	const companion = "dns-companion"
	dnsOptions.Rules[0].DefaultOptions.RawDefaultDNSRule.RuleSet = []string{tag, companion}
	companionPath := filepath.Join(t.TempDir(), "companion.json")
	require.NoError(t, os.WriteFile(companionPath, []byte(domains("companion.example")), 0o600))
	nextCompanionPath := filepath.Join(t.TempDir(), "new-companion.json")
	require.NoError(t, os.WriteFile(nextCompanionPath, []byte(domains("new-companion.example")), 0o600))
	hosts := func(tag, address string) option.DNSServerOptions {
		predefined := new(badjson.TypedMap[string, badoption.Listable[netip.Addr]])
		predefined.Put(refreshDomain, []netip.Addr{netip.MustParseAddr(address)})
		return option.DNSServerOptions{Type: C.DNSTypeHosts, Tag: tag, Options: &option.HostsDNSServerOptions{Predefined: predefined}}
	}
	dnsOptions.Servers = []option.DNSServerOptions{hosts("default", "192.0.2.1"), hosts("local-dns", "192.0.2.2")}
	dnsOptions.Final = "default"
	ctx := include.Context(service.ContextWithDefaultRegistry(t.Context()))
	instance, err := box.New(box.Options{Context: ctx, Options: option.Options{
		Log:       &option.LogOptions{Level: "warning"},
		DNS:       dnsOptions,
		Outbounds: []option.Outbound{{Type: C.TypeDirect}},
		Route:     &option.RouteOptions{RuleSet: []option.RuleSet{remoteRuleSet("/original"), localRuleSet(companion, companionPath)}},
		Experimental: &option.ExperimentalOptions{CacheFile: &option.CacheFileOptions{
			Enabled: true, Path: filepath.Join(t.TempDir(), "rules.db"),
		}},
	}})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, instance.Close()) })
	require.NoError(t, instance.Start())

	router := instance.Router()
	dnsRouter := service.FromContext[adapter.DNSRouter](ctx)
	cache := service.FromContext[adapter.CacheFile](ctx)
	require.NotNil(t, dnsRouter)
	require.NotNil(t, cache)
	lookup := func() (netip.Addr, error) {
		dnsCtx, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		query := new(mDNS.Msg)
		query.SetQuestion(refreshDomain+".", mDNS.TypeA)
		reply, err := dnsRouter.Exchange(dnsCtx, query, adapter.DNSQueryOptions{DisableCache: true})
		if err != nil {
			return netip.Addr{}, err
		}
		if len(reply.Answer) == 1 {
			if answer, ok := reply.Answer[0].(*mDNS.A); ok {
				addr, _ := netip.AddrFromSlice(answer.A)
				return addr.Unmap(), nil
			}
		}
		return netip.Addr{}, nil
	}
	addr, err := lookup()
	require.NoError(t, err)
	require.Equal(t, netip.MustParseAddr("192.0.2.1"), addr)
	held := routerRuleSet(t, router, tag)
	heldCompanion := routerRuleSet(t, router, companion)
	nextCompanion := localRuleSet(companion, nextCompanionPath)
	replacement := []option.RuleSet{remoteRuleSet("/replacement"), nextCompanion}

	t.Run("referenced set cannot disappear on restart", func(t *testing.T) {
		require.ErrorContains(t, router.UpdateRules(rejectRuleSetRules(tag), replacement[:1]), "rule-set not found: dns-companion")
		require.Same(t, held, routerRuleSet(t, router, tag))
		require.Same(t, heldCompanion, routerRuleSet(t, router, companion))
	})

	t.Run("failed update preserves active cache", func(t *testing.T) {
		require.Error(t, router.UpdateRules(rejectRuleSetRules("missing"), replacement))
		require.Same(t, held, routerRuleSet(t, router, tag))
		saved := cache.LoadRuleSet(tag)
		require.NotNil(t, saved)
		require.Equal(t, "old-initial", saved.LastEtag)
		require.JSONEq(t, domains("initial.example"), string(saved.Content))
	})

	t.Run("original source keeps refreshing for DNS", func(t *testing.T) {
		require.NoError(t, router.UpdateRules(rejectRuleSetRules(tag), replacement))
		current := routerRuleSet(t, router, tag)
		require.NotSame(t, current, held)
		require.NotSame(t, heldCompanion, routerRuleSet(t, router, companion))
		require.NoError(t, router.UpdateRules(rejectRuleSetRules(tag), replacement))
		require.Same(t, current, routerRuleSet(t, router, tag))

		allowRefresh.Store(true)
		// A second 304 confirms that the first one finished without changing
		// the replacement's cache. The requests are serialized per source.
		require.Eventually(t, func() bool {
			return oldRefreshNotModified.Load() >= 2
		}, 2*time.Second, 10*time.Millisecond, "the DNS-held original source must still refresh after the second route update")
		addr, err := lookup()
		require.NoError(t, err)
		require.Equal(t, netip.MustParseAddr("192.0.2.2"), addr)
		require.False(t, current.Match(&adapter.InboundContext{Domain: refreshDomain}))
		require.True(t, current.Match(&adapter.InboundContext{Domain: "replacement.example"}))
		saved := cache.LoadRuleSet(tag)
		require.NotNil(t, saved)
		require.Equal(t, "replacement", saved.LastEtag)
		require.JSONEq(t, domains("replacement.example"), string(saved.Content))
		replacementHash := sha256.Sum256([]byte(source.URL + "/replacement"))
		require.Equal(t, replacementHash[:], saved.URLHash)
	})

	t.Run("slow DNS-held source leaves active refresh running", func(t *testing.T) {
		current := routerRuleSet(t, router, tag)
		stallOriginal.Store(true)
		require.Eventually(t, originalStalled.Load, 2*time.Second, 10*time.Millisecond)
		refreshReplacement.Store(true)
		require.Eventually(t, func() bool {
			return current.Match(&adapter.InboundContext{Domain: "replacement-updated.example"})
		}, 2*time.Second, 10*time.Millisecond)
	})

	t.Run("route-only CIDR leaves DNS bindings intact", func(t *testing.T) {
		require.NoError(t, router.UpdateRules(rejectRuleSetRules(tag), []option.RuleSet{remoteRuleSet("/route-only"), nextCompanion}))
		require.True(t, routerRuleSet(t, router, tag).Metadata().ContainsIPCIDRRule)
		addr, err := lookup()
		require.NoError(t, err)
		require.Equal(t, netip.MustParseAddr("192.0.2.2"), addr)
	})
}
