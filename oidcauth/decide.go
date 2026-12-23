package oidcauth

import (
	"slices"
)

// DecisionInput is what an app knows at sign-in for Decide: whether it
// already has an account for the token's subject or email, and the token's
// own claims.
type DecisionInput struct {
	// AccountBySubject is true when the app has an account already linked to
	// Subject.
	AccountBySubject bool
	// AccountByEmail is true when the app has an account, not yet linked to a
	// subject, whose email equals Email.
	AccountByEmail bool

	Subject       string
	Email         string
	EmailVerified bool
	Groups        []string
	// GroupsPresent is Identity.GroupsPresent: false when the token carried no
	// groups claim at all.
	GroupsPresent bool

	// EmailLinkGroup is the group whose members may link an existing account
	// by email, e.g. "authelia-users".
	EmailLinkGroup string
	// CreateGroup is the group whose members get a new account when none
	// matches, e.g. "site-admins".
	CreateGroup string
}

// Outcome is what Decide tells the app to do.
type Outcome int

const (
	// Refuse means no sign-in; Decision.Reason says why.
	Refuse Outcome = iota
	// Link means sign in to the account already linked to the subject.
	Link
	// LinkByEmail means sign in to the account matched by email and store
	// the subject on it, so later sign-ins match by subject.
	LinkByEmail
	// Create means create an account for the subject and sign in to it.
	Create
)

func (o Outcome) String() string {
	switch o {
	case Link:
		return "link"
	case LinkByEmail:
		return "link by email"
	case Create:
		return "create"
	default:
		return "refuse"
	}
}

// Decision is Decide's answer. Reason is set only for Refuse.
type Decision struct {
	Outcome Outcome
	Reason  string
}

// Decide applies the sign-in rules for an app that keeps its own accounts:
//
//   - a token with no groups claim is refused, so a misconfigured client
//     never reads as "member of nothing" and strips memberships
//   - an account matched by subject is linked
//   - an account matched by email is linked only for a verified email in
//     EmailLinkGroup, otherwise refused; it never falls through to Create,
//     which would duplicate the account
//   - with no account, a member of CreateGroup gets one
//   - anything else is refused
//
// It does no I/O: the app looks up its accounts and supplies the answers.
func Decide(in DecisionInput) Decision {
	if !in.GroupsPresent {
		return Decision{Outcome: Refuse, Reason: "token has no groups claim"}
	}
	if in.Subject == "" {
		return Decision{Outcome: Refuse, Reason: "token has no subject"}
	}
	if in.AccountBySubject {
		return Decision{Outcome: Link}
	}
	if in.AccountByEmail {
		if !in.EmailVerified {
			return Decision{Outcome: Refuse, Reason: "email is not verified"}
		}
		if !inGroup(in.Groups, in.EmailLinkGroup) {
			return Decision{Outcome: Refuse, Reason: "account exists for this email but it may not be linked by email"}
		}
		return Decision{Outcome: LinkByEmail}
	}
	if inGroup(in.Groups, in.CreateGroup) {
		return Decision{Outcome: Create}
	}
	return Decision{Outcome: Refuse, Reason: "no account and not allowed to create one"}
}

func inGroup(groups []string, group string) bool {
	return group != "" && slices.Contains(groups, group)
}

// DiffMemberships returns the keys to add (in desired, not in current) and to
// remove (in current, not in desired), each sorted and without duplicates.
// Keys are whatever the app's memberships are keyed on, e.g. the website
// names a person's groups map to.
func DiffMemberships(desired, current []string) (add, remove []string) {
	return missingFrom(desired, current), missingFrom(current, desired)
}

func missingFrom(from, in []string) []string {
	var out []string
	for _, k := range from {
		if !slices.Contains(in, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
