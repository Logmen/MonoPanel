-- Which accounts connect to a service all of them share: memcached and
-- Sphinx, one instance each on a loopback port, neither of which asks who is
-- there. The panel fills the list when it first finds the service installed,
-- with every account there is by then: nothing changes for the sites that
-- use it already. An account that goes takes its rows with it, so that a
-- later one with its id does not find them.
CREATE TABLE IF NOT EXISTS service_access (
    service    TEXT NOT NULL,
    user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT NOT NULL,
    PRIMARY KEY (service, user_id)
);

-- The memory an administrator knowingly gave a Valkey instance past what an
-- account may set by itself: mp doctor names the larger ones without it.
CREATE TABLE IF NOT EXISTS valkey_memory (
    instance_id INTEGER PRIMARY KEY REFERENCES valkey_instances(id) ON DELETE CASCADE,
    memory_mb   INTEGER NOT NULL
);
