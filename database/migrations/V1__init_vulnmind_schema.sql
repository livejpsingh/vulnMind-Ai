-- VulnMind AI PostgreSQL + pgvector Initial Schema (Flyway V1)
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "vector";

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    email VARCHAR(255) NOT NULL UNIQUE,
    display_name VARCHAR(120) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'analyst',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(120) NOT NULL UNIQUE,
    slug VARCHAR(120) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE repositories (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(200) NOT NULL,
    source_type VARCHAR(32) NOT NULL, -- github, gitlab, local_git, zip
    source_uri TEXT NOT NULL,
    default_branch VARCHAR(120) NOT NULL DEFAULT 'main',
    authorized_scope JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE scan_jobs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    repository_id UUID NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
    mode VARCHAR(32) NOT NULL DEFAULT 'passive', -- passive, assisted, controlled_autonomous
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    config JSONB NOT NULL DEFAULT '{}'::jsonb,
    tool_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    model_versions JSONB NOT NULL DEFAULT '{}'::jsonb,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE scan_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    scanner_name VARCHAR(64) NOT NULL,
    scanner_version VARCHAR(64) NOT NULL,
    ruleset_version VARCHAR(64) NOT NULL DEFAULT 'default',
    exit_code INTEGER NOT NULL,
    success BOOLEAN NOT NULL,
    execution_ms INTEGER NOT NULL DEFAULT 0,
    artifact_uri TEXT,
    raw_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE language_profiles (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    language VARCHAR(64) NOT NULL,
    frameworks JSONB NOT NULL DEFAULT '[]'::jsonb,
    build_systems JSONB NOT NULL DEFAULT '[]'::jsonb,
    file_count INTEGER NOT NULL DEFAULT 0,
    deep_analysis_supported BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE dependencies (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    ecosystem VARCHAR(64) NOT NULL,
    package_name VARCHAR(255) NOT NULL,
    version VARCHAR(120) NOT NULL,
    manifest_path TEXT NOT NULL,
    is_reachable BOOLEAN DEFAULT NULL
);

CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    external_id VARCHAR(64) NOT NULL UNIQUE, -- CVE / GHSA / OSV ID
    cwe_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    cvss_score NUMERIC(3,1),
    cvss_vector TEXT,
    summary TEXT NOT NULL,
    patched_versions JSONB NOT NULL DEFAULT '[]'::jsonb,
    embedding vector(384)
);

CREATE TABLE findings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    title VARCHAR(300) NOT NULL,
    rule_id VARCHAR(160) NOT NULL,
    scanner VARCHAR(64) NOT NULL,
    severity VARCHAR(24) NOT NULL, -- critical, high, medium, low, info, unknown
    confidence VARCHAR(24) NOT NULL, -- high, medium, low
    risk_score NUMERIC(5,2) NOT NULL DEFAULT 0.0,
    status VARCHAR(32) NOT NULL DEFAULT 'candidate',
    file_path TEXT NOT NULL,
    start_line INTEGER NOT NULL,
    end_line INTEGER NOT NULL,
    cwe_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    owasp_categories JSONB NOT NULL DEFAULT '[]'::jsonb,
    description TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE finding_evidence (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    evidence_type VARCHAR(64) NOT NULL, -- source_snippet, taint_path, dependency_ref, verification_log
    source_file TEXT NOT NULL,
    line_start INTEGER NOT NULL,
    line_end INTEGER NOT NULL,
    content JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE attack_paths (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    title VARCHAR(300) NOT NULL,
    finding_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    reachability VARCHAR(32) NOT NULL,
    impact_summary TEXT NOT NULL,
    assumptions JSONB NOT NULL DEFAULT '[]'::jsonb,
    missing_evidence JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE agent_runs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    scan_job_id UUID NOT NULL REFERENCES scan_jobs(id) ON DELETE CASCADE,
    agent_name VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL,
    model_id VARCHAR(120),
    input_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    output_summary JSONB NOT NULL DEFAULT '{}'::jsonb,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE remediation_patches (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    patch_diff TEXT NOT NULL,
    explanation TEXT NOT NULL,
    regression_passed BOOLEAN NOT NULL DEFAULT FALSE,
    original_rule_retested BOOLEAN NOT NULL DEFAULT FALSE,
    human_approved BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE audit_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    actor VARCHAR(120) NOT NULL,
    action VARCHAR(120) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(120) NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
