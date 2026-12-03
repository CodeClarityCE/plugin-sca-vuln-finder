package main

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	vulnerabilityFinder "github.com/CodeClarityCE/plugin-sca-vuln-finder/src/types"
	knowledge "github.com/CodeClarityCE/utility-types/knowledge_db"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The cases are a copy of the API's exception-matching.cases.json, so both rules agree.
func TestExceptionMatchingMatchesTheAPIRule(t *testing.T) {
	raw, err := os.ReadFile("testdata/exception-matching-cases.json")
	require.NoError(t, err)
	var table struct {
		Cases []struct {
			Name     string `json:"name"`
			Instance struct {
				VulnerabilityId string   `json:"vulnerability_id"`
				Aliases         []string `json:"aliases"`
				Package         string   `json:"package"`
				Ecosystem       *string  `json:"ecosystem"`
				Version         string   `json:"version"`
			} `json:"instance"`
			Exception struct {
				Scope           string  `json:"scope"`
				VulnerabilityId string  `json:"vulnerability_id"`
				Package         *string `json:"package"`
				Ecosystem       *string `json:"ecosystem"`
				Version         *string `json:"version"`
				State           string  `json:"state"`
			} `json:"exception"`
			Excepted bool `json:"excepted"`
		} `json:"cases"`
	}
	require.NoError(t, json.Unmarshal(raw, &table))
	require.NotEmpty(t, table.Cases)

	now := time.Now()
	project, otherProject := uuid.New(), uuid.New()
	for _, c := range table.Cases {
		t.Run(c.Name, func(t *testing.T) {
			v := vulnerabilityFinder.Vulnerability{
				VulnerabilityId:    c.Instance.VulnerabilityId,
				AffectedDependency: c.Instance.Package,
				AffectedVersion:    c.Instance.Version,
			}
			if c.Instance.Ecosystem != nil {
				v.Ecosystem = *c.Instance.Ecosystem
			}
			if len(c.Instance.Aliases) > 0 {
				v.OSVMatch = &vulnerabilityFinder.OSVVulnerability{
					Vulnerability: knowledge.OSVItem{OSVId: c.Instance.VulnerabilityId, Aliases: c.Instance.Aliases},
				}
			}
			e := vulnerabilityException{
				ProjectId:       &project,
				VulnerabilityId: c.Exception.VulnerabilityId,
				Package:         c.Exception.Package,
				Ecosystem:       c.Exception.Ecosystem,
				Version:         c.Exception.Version,
				CreatedOn:       now.Add(-2 * time.Hour),
			}
			switch c.Exception.Scope {
			case "project":
			case "other_project":
				e.ProjectId = &otherProject
			default:
				t.Fatalf("unknown scope %q", c.Exception.Scope)
			}
			switch c.Exception.State {
			case "active":
			case "expires_later":
				e.ExpiresOn = ptr(now.Add(time.Hour))
			case "expired":
				e.ExpiresOn = ptr(now.Add(-time.Hour))
			case "not_yet_created":
				e.CreatedOn = now.Add(time.Hour)
			default:
				t.Fatalf("unknown state %q", c.Exception.State)
			}

			assert.Equal(t, c.Excepted, exceptionMatches(e, v, &project, now))
		})
	}
}

func TestExceptionMatchingSkipsRevokedExceptions(t *testing.T) {
	now := time.Now()
	project := uuid.New()
	e := vulnerabilityException{ProjectId: &project, VulnerabilityId: "CVE-1", CreatedOn: now.Add(-2 * time.Hour)}
	v := instance("CVE-1", "lodash", 9.8, "CRITICAL")
	require.True(t, exceptionMatches(e, v, &project, now))

	e.EndedOn = ptr(now.Add(-time.Hour))
	assert.False(t, exceptionMatches(e, v, &project, now))
	e.EndedOn = ptr(now.Add(time.Hour))
	assert.True(t, exceptionMatches(e, v, &project, now))
}

func TestOrganizationWideExceptionsMatchEveryProject(t *testing.T) {
	now := time.Now()
	project := uuid.New()
	e := vulnerabilityException{VulnerabilityId: "CVE-1", CreatedOn: now.Add(-time.Hour)}
	v := instance("CVE-1", "lodash", 9.8, "CRITICAL")

	assert.True(t, exceptionMatches(e, v, &project, now))
	assert.True(t, exceptionMatches(e, v, nil, now))
	e.ProjectId = &project
	assert.False(t, exceptionMatches(e, v, nil, now))
}

func TestNotificationSummaryLeavesExceptedFindingsOut(t *testing.T) {
	now := time.Now()
	project, otherProject := uuid.New(), uuid.New()
	created := now.Add(-2 * time.Hour)
	workspaces := map[string]vulnerabilityFinder.Workspace{
		".": {Vulnerabilities: []vulnerabilityFinder.Vulnerability{
			instance("CVE-1", "lodash", 9.8, "CRITICAL"),
			instance("CVE-1", "lodash-es", 9.0, "CRITICAL"),
			instance("CVE-2", "qs", 7.5, "HIGH"),
			instance("CVE-3", "axios", 6.0, "MEDIUM"),
			instance("CVE-4", "minimist", 5.0, "MEDIUM"),
			instance("CVE-5", "express", 3.0, "LOW"),
		}},
	}
	exceptions := []vulnerabilityException{
		// Excepts CVE-1 on lodash only, so CVE-1 stays at the lodash-es severity.
		{ProjectId: &project, VulnerabilityId: "cve-1", Package: ptr("lodash"), CreatedOn: created},
		// Organization-wide.
		{VulnerabilityId: "CVE-2", CreatedOn: created},
		// No effect: expired, revoked, another project's.
		{ProjectId: &project, VulnerabilityId: "CVE-3", CreatedOn: created, ExpiresOn: ptr(now.Add(-time.Hour))},
		{ProjectId: &project, VulnerabilityId: "CVE-4", CreatedOn: created, EndedOn: ptr(now.Add(-time.Hour))},
		{ProjectId: &otherProject, VulnerabilityId: "CVE-5", CreatedOn: created},
	}

	summary := buildVulnSummary(workspaces, summaryExclusion(nil, exceptions, &project, now))

	assert.Equal(t, 4, summary.Total)
	assert.Equal(t, map[string]int{"CRITICAL": 1, "HIGH": 0, "MEDIUM": 2, "LOW": 1, "NONE": 0}, summary.SeverityCounts)
	assert.Equal(t, "CRITICAL", summary.MaxSeverity)
	ids := []string{}
	for _, v := range summary.Top {
		ids = append(ids, v.VulnerabilityId)
	}
	assert.Equal(t, []string{"CVE-1", "CVE-3", "CVE-4", "CVE-5"}, ids)
	assert.Equal(t, "lodash-es", summary.Top[0].Dependency)
}

func TestNotificationSummaryAppliesPoliciesAndExceptionsTogether(t *testing.T) {
	now := time.Now()
	project := uuid.New()
	workspaces := map[string]vulnerabilityFinder.Workspace{
		".": {Vulnerabilities: []vulnerabilityFinder.Vulnerability{
			instance("CVE-1", "lodash", 9.8, "CRITICAL"),
			instance("CVE-2", "qs", 7.5, "HIGH"),
			instance("CVE-3", "axios", 5.0, "MEDIUM"),
		}},
	}
	exceptions := []vulnerabilityException{{ProjectId: &project, VulnerabilityId: "CVE-2", CreatedOn: now.Add(-time.Hour)}}

	summary := buildVulnSummary(workspaces, summaryExclusion(map[string]bool{"CVE-1": true}, exceptions, &project, now))

	assert.Equal(t, 1, summary.Total)
	require.Len(t, summary.Top, 1)
	assert.Equal(t, "CVE-3", summary.Top[0].VulnerabilityId)
}
