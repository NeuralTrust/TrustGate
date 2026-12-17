// Copyright 2026 NeuralTrust
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package oauth_test

import (
	"context"
	"strings"
	"testing"
	"time"

	appauth "github.com/NeuralTrust/TrustGate/pkg/app/auth"
	appoauth "github.com/NeuralTrust/TrustGate/pkg/app/oauth"
	infraoauth "github.com/NeuralTrust/TrustGate/pkg/infra/oauth"
	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

func TestSessionIndexWrittenOnSaveAndRemovedOnRetire(t *testing.T) {
	t.Parallel()
	store, mr := newSessionStore(t)
	ctx := context.Background()
	expires := time.Now().Add(2 * time.Hour).UTC()
	rec := defaultSession("gw-1", "org-1", "user-1", expires)
	if err := store.SaveSession(ctx, "refresh-1", rec); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := store.SaveSession(ctx, "refresh-2", rec); err != nil {
		t.Fatalf("save second: %v", err)
	}
	if n := indexSize(t, mr, "gw-1", "user-1"); n != 2 {
		t.Fatalf("index size = %d, want 2", n)
	}
	// An operator-IdP session for the same person is not an index member.
	operator := rec
	operator.AuthID = "auth-operator"
	operator.Groups = []string{"operator-only"}
	if err := store.SaveSession(ctx, "refresh-operator", operator); err != nil {
		t.Fatalf("save operator: %v", err)
	}
	if n := indexSize(t, mr, "gw-1", "user-1"); n != 2 {
		t.Fatalf("operator session entered the index, size %d", n)
	}
	if err := store.RetireSession(ctx, "refresh-1", time.Minute); err != nil {
		t.Fatalf("retire: %v", err)
	}
	if n := indexSize(t, mr, "gw-1", "user-1"); n != 1 {
		t.Fatalf("index size after retire = %d, want 1", n)
	}
	if got, err := store.GetSession(ctx, "refresh-1"); err != nil || got == nil {
		t.Fatalf("retired token must survive the grace window: %v %v", got, err)
	}
}

func TestApplyDirectoryGroupsUpdatesOnlyTheMatchingSessions(t *testing.T) {
	t.Parallel()
	store, mr := newSessionStore(t)
	ctx := context.Background()
	expires := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	match := defaultSession("gw-1", "org-1", "user-1", expires)
	match.Groups = []string{"eng", "idp-only"}
	match.ClaimGroups = []string{"idp-only", "eng"}
	match.ClaimSnapshot = true
	if err := store.SaveSession(ctx, "match", match); err != nil {
		t.Fatalf("save match: %v", err)
	}
	otherOrg := defaultSession("gw-1", "org-2", "user-1", expires)
	otherOrg.Groups = []string{"keep-org"}
	if err := store.SaveSession(ctx, "other-org", otherOrg); err != nil {
		t.Fatalf("save other org: %v", err)
	}
	otherGateway := defaultSession("gw-2", "org-1", "user-1", expires)
	otherGateway.Groups = []string{"keep-gw"}
	if err := store.SaveSession(ctx, "other-gw", otherGateway); err != nil {
		t.Fatalf("save other gateway: %v", err)
	}
	operator := match
	operator.AuthID = "auth-operator"
	operator.Groups = []string{"keep-idp"}
	operator.ClaimSnapshot = false
	operator.ClaimGroups = nil
	if err := store.SaveSession(ctx, "other-idp", operator); err != nil {
		t.Fatalf("save other idp: %v", err)
	}
	ttlBefore := mr.TTL(digestSessionKey("match"))

	updated, err := store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"eng"})
	if err != nil || updated != 1 {
		t.Fatalf("first push updated %d err %v", updated, err)
	}
	got, err := store.GetSession(ctx, "match")
	if err != nil || got == nil {
		t.Fatalf("load match: %v", err)
	}
	if !got.ExpiresAt.Equal(expires) || !sameList(got.Groups, []string{"eng", "idp-only"}) {
		t.Fatalf("after first push: %+v", got)
	}
	if mr.TTL(digestSessionKey("match")) > ttlBefore || ttlBefore-mr.TTL(digestSessionKey("match")) > time.Second {
		t.Fatalf("session ttl changed: before %s after %s", ttlBefore, mr.TTL(digestSessionKey("match")))
	}

	updated, err = store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"sre"})
	if err != nil || updated != 1 {
		t.Fatalf("second push updated %d err %v", updated, err)
	}
	got, err = store.GetSession(ctx, "match")
	if err != nil || got == nil {
		t.Fatalf("load match after removal: %v", err)
	}
	if !got.ExpiresAt.Equal(expires) || !sameList(got.Groups, []string{"eng", "idp-only", "sre"}) {
		t.Fatalf("claim group dropped or deadline moved: %+v", got)
	}
	updated, err = store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"sre"})
	if err != nil || updated != 1 {
		t.Fatalf("re-push updated %d err %v", updated, err)
	}
	got, err = store.GetSession(ctx, "match")
	if err != nil || got == nil || !sameList(got.Groups, []string{"eng", "idp-only", "sre"}) || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("re-push = %+v err %v", got, err)
	}
	updated, err = store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", nil)
	if err != nil || updated != 1 {
		t.Fatalf("empty push updated %d err %v", updated, err)
	}
	got, err = store.GetSession(ctx, "match")
	if err != nil || got == nil || !sameList(got.Groups, []string{"eng", "idp-only"}) || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("empty push = %+v err %v", got, err)
	}
	for _, token := range []string{"other-org", "other-gw", "other-idp"} {
		untouched, err := store.GetSession(ctx, token)
		if err != nil || untouched == nil {
			t.Fatalf("load %s: %v", token, err)
		}
		if token == "other-org" && !sameList(untouched.Groups, []string{"keep-org"}) {
			t.Fatalf("other org changed: %+v", untouched)
		}
		if token == "other-gw" && !sameList(untouched.Groups, []string{"keep-gw"}) {
			t.Fatalf("other gateway changed: %+v", untouched)
		}
		if token == "other-idp" && !sameList(untouched.Groups, []string{"keep-idp"}) {
			t.Fatalf("other idp changed: %+v", untouched)
		}
	}
}

func TestApplyDirectoryGroupsWithNoSessionStoresTheList(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		input []string
		want  []string
	}{
		{"groups", []string{"eng", "sre"}, []string{"eng", "sre"}},
		{"empty push", []string{}, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store, mr := newSessionStore(t)
			ctx := context.Background()
			updated, err := store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", tt.input)
			if err != nil || updated != 0 {
				t.Fatalf("updated %d err %v", updated, err)
			}
			got, _, ok, err := store.LookupDirectoryGroups(ctx, "gw-1", "org-1", "user-1")
			if err != nil || !ok || !sameList(got, tt.want) {
				t.Fatalf("lookup = %v ok %v err %v, want %v", got, ok, err, tt.want)
			}
			for _, k := range mr.Keys() {
				if mr.TTL(k) != 0 {
					t.Fatalf("key %s expires in %v", k, mr.TTL(k))
				}
			}
			if _, _, ok, _ := store.LookupDirectoryGroups(ctx, "gw-1", "org-1", "other"); ok {
				t.Fatal("another subject sees the list")
			}
		})
	}
}

func TestApplyDirectoryGroupsDropsAnExpiredIndexMember(t *testing.T) {
	t.Parallel()
	store, mr := newSessionStore(t)
	ctx := context.Background()
	rec := defaultSession("gw-1", "org-1", "user-1", time.Now().Add(time.Hour).UTC())
	if err := store.SaveSession(ctx, "refresh-1", rec); err != nil {
		t.Fatalf("save: %v", err)
	}
	mr.Del(digestSessionKey("refresh-1"))
	updated, err := store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"eng"})
	if err != nil || updated != 0 {
		t.Fatalf("updated %d err %v", updated, err)
	}
	if indexSize(t, mr, "gw-1", "user-1") != 0 {
		t.Fatal("expired session stayed in the owner index")
	}
	if mr.Exists(digestSessionKey("refresh-1")) {
		t.Fatal("expired session was written back")
	}
}

func TestApplyDirectoryGroupsKeepsTheRotationGraceTTL(t *testing.T) {
	t.Parallel()
	store, mr := newSessionStore(t)
	ctx := context.Background()
	expires := time.Now().Add(2 * time.Hour).UTC()
	rec := defaultSession("gw-1", "org-1", "user-1", expires)
	rec.Groups = []string{"A"}
	rec.ClaimGroups = []string{"A"}
	rec.ClaimSnapshot = true
	if err := store.SaveSession(ctx, "refresh-1", rec); err != nil {
		t.Fatalf("save: %v", err)
	}
	key := digestSessionKey("refresh-1")
	mr.SetTTL(key, 60*time.Second)

	updated, err := store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"C"})
	if err != nil || updated != 1 {
		t.Fatalf("updated %d err %v", updated, err)
	}
	if !mr.Exists(key) {
		t.Fatal("session in its rotation grace was deleted")
	}
	if ttl := mr.TTL(key); ttl <= 0 || ttl > 60*time.Second {
		t.Fatalf("ttl = %s, want the remaining grace window", ttl)
	}
	got, err := store.GetSession(ctx, "refresh-1")
	if err != nil || got == nil || !sameList(got.Groups, []string{"A", "C"}) || !got.ExpiresAt.Equal(expires) {
		t.Fatalf("grace session = %+v err %v", got, err)
	}
}

func TestApplyDirectoryGroupsDoesNotRecreateARetiredSession(t *testing.T) {
	t.Parallel()
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = rdb.Close() })
	const refresh = "refresh-retired"
	sessionKey := digestSessionKey(refresh)
	rdb.AddHook(dropSessionOnConditionalSet{key: sessionKey, mr: mr})
	store := infraoauth.NewStore(rdb)
	ctx := context.Background()
	rec := defaultSession("gw-1", "org-1", "user-1", time.Now().Add(time.Hour).UTC())
	rec.Groups = []string{"A"}
	rec.ClaimGroups = []string{"A"}
	rec.ClaimSnapshot = true
	if err := store.SaveSession(ctx, refresh, rec); err != nil {
		t.Fatalf("save: %v", err)
	}

	updated, err := store.ApplyDirectoryGroups(ctx, "org-1", "gw-1", "user-1", []string{"C"})
	if err != nil || updated != 0 {
		t.Fatalf("updated %d err %v", updated, err)
	}
	if mr.Exists(sessionKey) {
		t.Fatal("retired session was recreated")
	}
}

// dropSessionOnConditionalSet deletes the session key once the groups write
// has read it and is about to SET XX KEEPTTL, which is the rotation race.
type dropSessionOnConditionalSet struct {
	key string
	mr  *miniredis.Miniredis
}

func (h dropSessionOnConditionalSet) DialHook(next redis.DialHook) redis.DialHook { return next }

func (h dropSessionOnConditionalSet) ProcessHook(next redis.ProcessHook) redis.ProcessHook {
	return func(ctx context.Context, cmd redis.Cmder) error {
		args := cmd.Args()
		if len(args) > 1 && strings.EqualFold(cmd.Name(), "set") && setOnlyIfPresentKeepingTTL(args) {
			if key, ok := args[1].(string); ok && key == h.key {
				h.mr.Del(key)
			}
		}
		return next(ctx, cmd)
	}
}

func (h dropSessionOnConditionalSet) ProcessPipelineHook(next redis.ProcessPipelineHook) redis.ProcessPipelineHook {
	return next
}

func setOnlyIfPresentKeepingTTL(args []interface{}) bool {
	var present, keep bool
	for _, arg := range args {
		s, ok := arg.(string)
		if !ok {
			continue
		}
		switch strings.ToLower(s) {
		case "xx":
			present = true
		case "keepttl":
			keep = true
		}
	}
	return present && keep
}

func defaultSession(gateway, org, subject string, expires time.Time) appoauth.SessionRecord {
	return appoauth.SessionRecord{
		Subject: subject, GatewayID: gateway, Org: org,
		AuthID: appauth.DefaultIdPAuthID().String(), ExpiresAt: expires,
	}
}

func indexSize(t *testing.T, mr *miniredis.Miniredis, gateway, subject string) int {
	t.Helper()
	members, err := mr.SMembers("oauth:session-by-owner:" + gateway + ":" + subject)
	if err != nil {
		return 0
	}
	return len(members)
}

func sameList(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}
