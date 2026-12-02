-- One keyed digest per registration credential, with no link between them.
CREATE TABLE oid4vc_walletprovider_registrations (
    digest BYTEA PRIMARY KEY NOT NULL
);

CREATE TABLE oid4vc_walletprovider_registration_secret (
    id TEXT PRIMARY KEY NOT NULL,
    record BYTEA NOT NULL
);
