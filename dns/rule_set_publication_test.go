package dns

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type publicationTestSet struct {
	adapter.RuleSet
	name     string
	metadata atomic.Pointer[adapter.RuleSetMetadata]
}

func (s *publicationTestSet) Name() string { return s.name }
func (s *publicationTestSet) Metadata() adapter.RuleSetMetadata {
	return *s.metadata.Load()
}

type publicationTestRouter struct {
	adapter.Router
	bound, active map[string]adapter.RuleSet
}

func (r *publicationTestRouter) RuleSet(tag string) (adapter.RuleSet, bool) {
	set, ok := r.active[tag]
	return set, ok
}

func (r *publicationTestRouter) DNSRuleSetMetadataForUpdate(ruleSet adapter.RuleSet) (map[string]adapter.RuleSetMetadata, bool) {
	if r.bound[ruleSet.Name()] != ruleSet {
		return nil, false
	}
	result := make(map[string]adapter.RuleSetMetadata, len(r.bound))
	for tag, set := range r.bound {
		result[tag] = set.Metadata()
	}
	return result, true
}

func TestDNSRuleSetValidationAndPublicationAreSerialized(t *testing.T) {
	a, b, replacement := &publicationTestSet{name: "a"}, &publicationTestSet{name: "b"}, &publicationTestSet{name: "a"}
	initialA := adapter.RuleSetMetadata{ContainsDNSQueryTypeRule: true, ContainsNonIPCIDRRule: true}
	nextA := adapter.RuleSetMetadata{ContainsNonIPCIDRRule: true}
	initialB := adapter.RuleSetMetadata{ContainsNonIPCIDRRule: true}
	nextB := adapter.RuleSetMetadata{ContainsIPCIDRRule: true, ContainsNonIPCIDRRule: true}
	a.metadata.Store(&initialA)
	replacement.metadata.Store(&initialA)
	b.metadata.Store(&initialB)
	router := &publicationTestRouter{
		bound:  map[string]adapter.RuleSet{"a": a, "b": b},
		active: map[string]adapter.RuleSet{"a": replacement, "b": b},
	}
	dnsRouter := &Router{
		ctx:     service.ContextWith[adapter.Router](context.Background(), router),
		started: true,
		rawRules: []option.DNSRule{{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultDNSRule{
				RawDefaultDNSRule: option.RawDefaultDNSRule{RuleSet: []string{"a", "b"}},
			},
		}},
	}

	ready, release := make(chan struct{}), make(chan struct{})
	defer func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}()
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		first <- dnsRouter.PublishRuleSetUpdate(a, nextA, func() {
			close(ready)
			<-release
			a.metadata.Store(&nextA)
		})
	}()
	select {
	case <-ready:
	case err := <-first:
		t.Fatalf("the first change should pass validation: %v", err)
	case <-time.After(2 * time.Second):
		t.Fatal("the first change did not reach publication")
	}
	go func() {
		second <- dnsRouter.PublishRuleSetUpdate(b, nextB, func() { b.metadata.Store(&nextB) })
	}()
	select {
	case err := <-second:
		t.Fatalf("the second change completed before the first was published: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	require.NoError(t, <-first)
	require.ErrorContains(t, <-second, "Legacy Address Filter")
	require.Equal(t, nextA, a.Metadata())
	require.Equal(t, initialB, b.Metadata())
}

func TestDNSRouteRuleSetsValidateTheWholeCandidate(t *testing.T) {
	disablesLegacy := &publicationTestSet{name: "a"}
	disablesLegacy.metadata.Store(&adapter.RuleSetMetadata{ContainsDNSQueryTypeRule: true})
	domainOnly := &publicationTestSet{name: "a"}
	domainOnly.metadata.Store(&adapter.RuleSetMetadata{ContainsNonIPCIDRRule: true})
	cidrOnly := &publicationTestSet{name: "b"}
	cidrOnly.metadata.Store(&adapter.RuleSetMetadata{ContainsIPCIDRRule: true})
	dnsRouter := &Router{rawRules: []option.DNSRule{{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultDNSRule{
			RawDefaultDNSRule: option.RawDefaultDNSRule{RuleSet: []string{"a", "b"}},
		},
	}}}
	published := false
	publish := func() error { published = true; return nil }
	err := dnsRouter.PublishRouteRuleSets(map[string]adapter.RuleSet{"a": disablesLegacy, "b": cidrOnly}, publish)
	require.ErrorContains(t, err, "validate DNS rules for restart")
	require.False(t, published)

	// Changing both references together makes a valid legacy DNS configuration
	// for the next start. It does not change the running DNS mode.
	require.NoError(t, dnsRouter.PublishRouteRuleSets(map[string]adapter.RuleSet{"a": domainOnly, "b": cidrOnly}, publish))
	require.True(t, published)
}
