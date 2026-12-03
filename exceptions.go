package main

import (
	"context"
	"strings"
	"time"

	vulnerabilityFinder "github.com/CodeClarityCE/plugin-sca-vuln-finder/src/types"
	matcher "github.com/CodeClarityCE/plugin-sca-vuln-finder/src/vulnerabilityMatcher"
	codeclarity "github.com/CodeClarityCE/utility-types/codeclarity_db"
	"github.com/google/uuid"
	"github.com/uptrace/bun"
)

// vulnerabilityException is the part of a vulnerability_exception row the summary matches on.
// A null package, ecosystem or version matches any; a null project means organization-wide.
type vulnerabilityException struct {
	bun.BaseModel `bun:"table:vulnerability_exception,alias:e"`

	ProjectId       *uuid.UUID `bun:"projectId"`
	VulnerabilityId string     `bun:"vulnerability_id"`
	Package         *string    `bun:"package"`
	Ecosystem       *string    `bun:"ecosystem"`
	Version         *string    `bun:"version"`
	CreatedOn       time.Time  `bun:"created_on"`
	EndedOn         *time.Time `bun:"ended_on"`
	ExpiresOn       *time.Time `bun:"expires_on"`
}

// activeNowSQL is exceptionActive's rule in SQL at now(): created, and neither ended nor expired.
const activeNowSQL = `e.created_on <= now()
	AND (e.ended_on IS NULL OR e.ended_on > now())
	AND (e.expires_on IS NULL OR e.expires_on > now())`

// exceptionActive reports whether the exception applies at now; activeNowSQL is the same rule in SQL.
func exceptionActive(e vulnerabilityException, now time.Time) bool {
	return !e.CreatedOn.After(now) &&
		(e.EndedOn == nil || e.EndedOn.After(now)) &&
		(e.ExpiresOn == nil || e.ExpiresOn.After(now))
}

// analysisExceptions reads the exceptions active now that apply to the analysis's project:
// its own and the organization-wide ones.
func analysisExceptions(ctx context.Context, db *bun.DB, analysis codeclarity.Analysis) ([]vulnerabilityException, error) {
	exceptions := []vulnerabilityException{}
	query := db.NewSelect().
		Model(&exceptions).
		Where(`e."organizationId" = ?`, analysis.OrganizationId).
		Where(activeNowSQL)
	if analysis.ProjectId != nil {
		query = query.Where(`(e."projectId" IS NULL OR e."projectId" = ?)`, *analysis.ProjectId)
	} else {
		query = query.Where(`e."projectId" IS NULL`)
	}
	err := query.Scan(ctx)
	return exceptions, err
}

// exceptionMatches reports whether the exception, active at now, covers the finding of the
// project, with the API's rule (ADR 0028).
func exceptionMatches(e vulnerabilityException, v vulnerabilityFinder.Vulnerability, project *uuid.UUID, now time.Time) bool {
	if e.ProjectId != nil && (project == nil || *e.ProjectId != *project) {
		return false
	}
	if !exceptionActive(e, now) {
		return false
	}
	if e.Package != nil && *e.Package != v.AffectedDependency {
		return false
	}
	if e.Ecosystem != nil && *e.Ecosystem != v.Ecosystem {
		return false
	}
	if e.Version != nil && *e.Version != v.AffectedVersion {
		return false
	}
	for _, id := range matcher.InstanceIDs(v) {
		if strings.EqualFold(id, strings.TrimSpace(e.VulnerabilityId)) {
			return true
		}
	}
	return false
}

// summaryExclusion leaves out of the summary the findings an exception active at now covers.
func summaryExclusion(exceptions []vulnerabilityException, project *uuid.UUID, now time.Time) func(vulnerabilityFinder.Vulnerability) bool {
	return func(v vulnerabilityFinder.Vulnerability) bool {
		for _, e := range exceptions {
			if exceptionMatches(e, v, project, now) {
				return true
			}
		}
		return false
	}
}
