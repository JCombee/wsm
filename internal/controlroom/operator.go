package controlroom

import (
	"fmt"
	"net/http"
	"regexp"
)

// What the control room's pod is built from, pinned by digest (ADR 0023,
// CLAUDE.md invariant 16). deploy/controlroom/Containerfile repeats the
// base and the Paperclip version; a test keeps them equal.
const (
	// BaseImage is node:24-trixie-slim as pulled on 24 November 2026.
	BaseImage = "docker.io/library/node@sha256:6709bf854652e2d21610e952df82ff9c0b98cc7315acdce75236bbb66bd8aa06"
	// PaperclipVersion is the Paperclip release the image installs.
	PaperclipVersion = "2026.1117.0"
	// S3ImageRef is Versity S3 Gateway v1.11.0, by index digest (spike 07).
	S3ImageRef = "docker.io/versity/versitygw@sha256:8319a530d08d537426e2f855bae5280709795dc73a3f0c347973ef915d6343c5"
)

// Operator is the identity wsm presents to a control room's Paperclip in
// its trusted Cloud headers: the owner of the stack. Paperclip makes the
// owner instance admin and seeds the stack's company on the first such
// request (spike 07). The front door passes the same identity (spike 08).
type Operator struct {
	// StackID names the stack, such as the project's slug.
	StackID string
	// CompanyName is the name of the company Paperclip seeds.
	CompanyName string
	UserID      string
	Email       string
	Name        string
}

// headerValue is what an operator field may hold: printable ASCII without
// control characters, at most 128 bytes.
var headerValue = regexp.MustCompile(`^[\x20-\x7e]{1,128}$`)

// Headers returns the trusted headers for a request to the control room's
// Paperclip: the tenant token from the control room's secrets and the
// operator's identity. They are as secret as the token.
func (op Operator) Headers(s Secrets) (http.Header, error) {
	if err := s.Validate(); err != nil {
		return nil, err
	}
	fields := []struct{ name, value string }{
		{"stack ID", op.StackID}, {"company name", op.CompanyName},
		{"user ID", op.UserID}, {"email", op.Email}, {"name", op.Name},
	}
	for _, f := range fields {
		if !headerValue.MatchString(f.value) {
			return nil, fmt.Errorf("controlroom: operator %s must be 1-128 printable ASCII characters", f.name)
		}
	}
	h := http.Header{}
	h.Set("X-Paperclip-Cloud-Tenant-Token", s.TenantToken)
	h.Set("X-Paperclip-Cloud-User-Id", op.UserID)
	h.Set("X-Paperclip-Cloud-User-Email", op.Email)
	h.Set("X-Paperclip-Cloud-User-Name", op.Name)
	h.Set("X-Paperclip-Cloud-Stack-Id", op.StackID)
	h.Set("X-Paperclip-Cloud-Stack-Role", "owner")
	h.Set("X-Paperclip-Cloud-Paperclip-Company-Name", op.CompanyName)
	return h, nil
}
