-- One keyed digest per registration credential, with no link between them.
CREATE TABLE oid4vc_walletprovider_registrations (
    digest BLOB PRIMARY KEY NOT NULL
);

CREATE TABLE oid4vc_walletprovider_registration_secret (
    id TEXT PRIMARY KEY NOT NULL,
    record BLOB NOT NULL
);
