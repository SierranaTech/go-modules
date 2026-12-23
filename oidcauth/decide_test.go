package oidcauth_test

import (
	"slices"
	"testing"

	"github.com/SierranaTech/go-modules/oidcauth"
)

// signIn is a token for a verified household member with no existing
// account; each case changes only what it is about.
func signIn(mod func(*oidcauth.DecisionInput)) oidcauth.DecisionInput {
	in := oidcauth.DecisionInput{
		Subject: "sub-1", Email: "alice@example.com", EmailVerified: true,
		Groups: []string{"authelia-users"}, GroupsPresent: true,
		EmailLinkGroup: "authelia-users", CreateGroup: "site-admins",
	}
	if mod != nil {
		mod(&in)
	}
	return in
}

func TestDecide(t *testing.T) {
	for name, tc := range map[string]struct {
		in   oidcauth.DecisionInput
		want oidcauth.Outcome
	}{
		"subject match links": {
			signIn(func(in *oidcauth.DecisionInput) { in.AccountBySubject = true }), oidcauth.Link,
		},
		"subject match wins over email match": {
			signIn(func(in *oidcauth.DecisionInput) {
				in.AccountBySubject, in.AccountByEmail = true, true
				in.Groups = []string{"site-admins"}
			}), oidcauth.Link,
		},
		"subject match with an empty groups list still links": {
			signIn(func(in *oidcauth.DecisionInput) { in.AccountBySubject, in.Groups = true, []string{} }), oidcauth.Link,
		},
		"missing groups claim refuses even with a subject match": {
			signIn(func(in *oidcauth.DecisionInput) { in.AccountBySubject, in.Groups, in.GroupsPresent = true, nil, false }),
			oidcauth.Refuse,
		},
		"missing groups claim refuses a would-be create": {
			signIn(func(in *oidcauth.DecisionInput) { in.Groups, in.GroupsPresent = nil, false }), oidcauth.Refuse,
		},
		"empty subject refuses": {
			signIn(func(in *oidcauth.DecisionInput) { in.Subject, in.AccountBySubject = "", true }), oidcauth.Refuse,
		},
		"email match in the link group links by email": {
			signIn(func(in *oidcauth.DecisionInput) { in.AccountByEmail = true }), oidcauth.LinkByEmail,
		},
		"email match outside the link group refuses": {
			signIn(func(in *oidcauth.DecisionInput) {
				in.AccountByEmail = true
				in.Groups = []string{"portal-users"}
			}), oidcauth.Refuse,
		},
		"email match in the create group only refuses rather than duplicating": {
			signIn(func(in *oidcauth.DecisionInput) {
				in.AccountByEmail = true
				in.Groups = []string{"site-admins"}
			}), oidcauth.Refuse,
		},
		"unverified email match in the link group refuses": {
			signIn(func(in *oidcauth.DecisionInput) { in.AccountByEmail, in.EmailVerified = true, false }), oidcauth.Refuse,
		},
		"no account in the create group creates": {
			signIn(func(in *oidcauth.DecisionInput) { in.Groups = []string{"portal-users", "site-admins"} }), oidcauth.Create,
		},
		"no account outside the create group refuses": {
			signIn(nil), oidcauth.Refuse,
		},
		"no account with an empty groups list refuses": {
			signIn(func(in *oidcauth.DecisionInput) { in.Groups = []string{} }), oidcauth.Refuse,
		},
		"unset create group never matches an empty-named group": {
			signIn(func(in *oidcauth.DecisionInput) { in.CreateGroup, in.Groups = "", []string{""} }), oidcauth.Refuse,
		},
		"unset link group never matches an empty-named group": {
			signIn(func(in *oidcauth.DecisionInput) {
				in.AccountByEmail, in.EmailLinkGroup, in.Groups = true, "", []string{""}
			}), oidcauth.Refuse,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := oidcauth.Decide(tc.in)
			if got.Outcome != tc.want {
				t.Fatalf("Decide = %v (%q), want %v", got.Outcome, got.Reason, tc.want)
			}
			if (got.Outcome == oidcauth.Refuse) != (got.Reason != "") {
				t.Errorf("Reason = %q for outcome %v; want a reason exactly when refusing", got.Reason, got.Outcome)
			}
		})
	}
}

func TestDiffMemberships(t *testing.T) {
	for name, tc := range map[string]struct {
		desired, current []string
		add, remove      []string
	}{
		"adds new keys":                   {[]string{"b", "a"}, nil, []string{"a", "b"}, nil},
		"removes dropped keys":            {nil, []string{"z", "y"}, nil, []string{"y", "z"}},
		"no-op when equal in any order":   {[]string{"a", "b"}, []string{"b", "a"}, nil, nil},
		"both ways, sorted":               {[]string{"c", "a", "b"}, []string{"d", "b", "e"}, []string{"a", "c"}, []string{"d", "e"}},
		"duplicates collapse":             {[]string{"a", "a", "b"}, []string{"c", "c"}, []string{"a", "b"}, []string{"c"}},
		"empty desired removes all":       {[]string{}, []string{"a"}, nil, []string{"a"}},
		"nil inputs are a no-op":          {nil, nil, nil, nil},
		"keys are compared exactly":       {[]string{"Site"}, []string{"site"}, []string{"Site"}, []string{"site"}},
		"unchanged keys are left alone":   {[]string{"a", "b"}, []string{"a"}, []string{"b"}, nil},
		"current-only keys are removed":   {[]string{"a"}, []string{"a", "b"}, nil, []string{"b"}},
		"ordering ignores input ordering": {[]string{"m", "c", "x"}, []string{"q", "b"}, []string{"c", "m", "x"}, []string{"b", "q"}},
	} {
		t.Run(name, func(t *testing.T) {
			add, remove := oidcauth.DiffMemberships(tc.desired, tc.current)
			if !slices.Equal(add, tc.add) || !slices.Equal(remove, tc.remove) {
				t.Fatalf("DiffMemberships(%v, %v) = add %v remove %v, want add %v remove %v",
					tc.desired, tc.current, add, remove, tc.add, tc.remove)
			}
		})
	}
}
