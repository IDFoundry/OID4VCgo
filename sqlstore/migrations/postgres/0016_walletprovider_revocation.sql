CREATE TABLE oid4vc_walletprovider_status_periods (
    base_uri TEXT PRIMARY KEY NOT NULL,
    period_seconds BIGINT NOT NULL CHECK (period_seconds > 0)
);

CREATE TABLE oid4vc_walletprovider_revocation_rules (
    provider TEXT NOT NULL,
    evidence_kind TEXT NOT NULL,
    app_id TEXT NOT NULL,
    app_version TEXT NOT NULL,
    PRIMARY KEY (provider, evidence_kind, app_id, app_version)
);
