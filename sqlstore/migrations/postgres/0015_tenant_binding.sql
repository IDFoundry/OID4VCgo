CREATE TABLE oid4vc_tenant_binding (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    marker BYTEA NOT NULL
);

-- Use the triggering table's namespace even when the caller's search_path
-- points elsewhere or the tenant schema was renamed after migration.
CREATE OR REPLACE FUNCTION oid4vc_status_indices_counted() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    EXECUTE pg_catalog.format(
        'INSERT INTO %I.oid4vc_status_list_count_shards AS counts (uri, shard, reserved)
         VALUES ($1, $2, 1) ON CONFLICT (uri, shard) DO UPDATE SET reserved = counts.reserved + 1',
        TG_TABLE_SCHEMA) USING NEW.uri, NEW.idx % 32;
    RETURN NULL;
END
$$;

CREATE OR REPLACE FUNCTION oid4vc_status_indices_versioned() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    EXECUTE pg_catalog.format(
        'INSERT INTO %I.oid4vc_status_list_versions AS versions (uri, version)
         VALUES ($1, 1) ON CONFLICT (uri) DO UPDATE SET version = versions.version + 1',
        TG_TABLE_SCHEMA) USING NEW.uri;
    RETURN NULL;
END
$$;
