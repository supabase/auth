-- Supports keyset pagination of GET /admin/oauth/clients, which lists
-- non-deleted clients ordered by (created_at desc, id desc).
/* auth_migration: 20261215120000 */
create index if not exists oauth_clients_created_at_id_idx
    on {{ index .Options "Namespace" }}.oauth_clients (created_at desc, id desc)
    where deleted_at is null;
