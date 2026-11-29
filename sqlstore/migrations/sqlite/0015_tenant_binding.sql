CREATE TABLE oid4vc_tenant_binding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    marker BLOB NOT NULL
);
