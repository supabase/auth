{
  pkgs,
  flake,
  perSystem,
  ...
}:
flake.inputs.nixpkgs.lib.nixos.runTest {
  name = "auth";
  hostPkgs = pkgs;
  node.specialArgs = { inherit flake perSystem; };
  nodes.server =
    { config, ... }:
    {
      imports = [
        (import flake.nixosModules.auth)
      ];

      services.auth = {
        enable = true;
        package = perSystem.self.default;
        # Test-only credentials. Real deployments keep this file outside the store.
        environmentFile = toString (
          pkgs.writeText "gotrue-secrets.env" ''
            DATABASE_URL=postgres://supabase_auth_admin:secret@localhost:5432/postgres
            GOTRUE_JWT_SECRET=test-only-jwt-secret-with-at-least-32-characters
          ''
        );
      };

      services.postgresql = {
        enable = true;
        enableTCPIP = true;
        initialScript = pkgs.writeText "init-postgres-with-password" ''
          CREATE USER supabase_admin LOGIN CREATEROLE CREATEDB REPLICATION BYPASSRLS;

          -- Supabase super admin
          CREATE USER supabase_auth_admin NOINHERIT CREATEROLE LOGIN NOREPLICATION PASSWORD 'secret';
          CREATE SCHEMA IF NOT EXISTS auth AUTHORIZATION supabase_auth_admin;
          GRANT CREATE ON DATABASE postgres TO supabase_auth_admin;
          ALTER USER supabase_auth_admin SET search_path = 'auth';
        '';
        authentication = ''
          host postgres supabase_auth_admin samenet scram-sha-256
        '';
      };
    };
  testScript =
    { nodes, ... }:
    ''
      start_all()

      server.wait_for_unit("multi-user.target")
      server.wait_for_unit("postgresql.service")

      server.wait_for_unit("gotrue.service")
      server.wait_for_open_port(9999)
      server.succeed("curl --fail http://localhost:9999/health")
    '';
}
