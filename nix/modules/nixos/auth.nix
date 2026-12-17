{
  pkgs,
  lib,
  config,
  ...
}:
let
  cfg = config.services.auth;
  default_settings = rec {
    PORT = toString cfg.port;
    API_EXTERNAL_URL = "http://localhost:${toString cfg.port}";
    DB_HOST = "localhost";
    DB_NAME = "postgres";
    DB_PORT = "5432";
    DB_USER = "supabase_auth_admin";
    DISABLE_SIGNUP = "false";
    GOTRUE_API_EXTERNAL_URL = "http://localhost:${toString cfg.port}";
    GOTRUE_DB_DRIVER = "postgres";
    GOTRUE_DB_HOST = DB_HOST;
    GOTRUE_DB_NAME = DB_NAME;
    GOTRUE_DB_PORT = DB_PORT;
    GOTRUE_DB_USER = DB_USER;
    GOTRUE_DISABLE_SIGNUP = "false";
    GOTRUE_JWT_DEFAULT_GROUP_NAME = "authenticated";
    GOTRUE_JWT_EXP = "3600";
    GOTRUE_MAILER_AUTOCONFIRM = "true";

    # Both v2 & v3 support reloading via signals, on linux this is SIGUSR1.
    GOTRUE_RELOADING_SIGNAL_ENABLED = "true";
    GOTRUE_RELOADING_SIGNAL_NUMBER = "10";

    # Both v2 & v3 disable the poller. While gotrue sets it to off by default we
    # defensively set it to false here.
    GOTRUE_RELOADING_POLLER_ENABLED = "false";

    # Determines how much idle time must pass before triggering a reload. This
    # ensures only 1 reload operation occurs during a burst of config updates.
    GOTRUE_RELOADING_GRACE_PERIOD_INTERVAL = "2s";

    # v3 does not use filesystem notifications for config reloads.
    GOTRUE_RELOADING_NOTIFY_ENABLED = "false";

    GOTRUE_SITE_URL = "http://localhost:3000";
    GOTRUE_SMTP_ADMIN_EMAIL = "admin@example.com";
    GOTRUE_SMTP_HOST = "localhost";
    GOTRUE_SMTP_PASS = "";
    GOTRUE_SMTP_PORT = "2500";
    GOTRUE_SMTP_SENDER_NAME = "Supabase";
    GOTRUE_SMTP_USER = "";
    JWT_DEFAULT_GROUP_NAME = "authenticated";
    JWT_EXP = "3600";
    MAILER_AUTOCONFIRM = "true";
    SITE_URL = "http://localhost:3000";
    SMTP_ADMIN_EMAIL = "admin@example.com";
    SMTP_HOST = "localhost";
    SMTP_PASS = "";
    SMTP_PORT = "2500";
    SMTP_SENDER_NAME = "Supabase";
    SMTP_USER = "";
  };
  # Non-secret settings only: this file lives in the world-readable nix store.
  auth_env = pkgs.writeText "auth.env" (
    lib.concatStringsSep "\n" (
      lib.mapAttrsToList (name: value: "${name}=${value}") (default_settings // cfg.settings)
    )
    + "\n"
  );
in
{
  options.services.auth = {
    enable = lib.mkEnableOption "Supabase Auth Service";

    package = lib.mkOption {
      type = lib.types.package;
      description = "The Supabase Auth package to use.";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 9999;
      description = "Port to run the auth service on.";
    };

    environmentFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/run/secrets/gotrue.env";
      description = ''
        Path to an environment file, kept outside the nix store, that must
        define the secrets: DATABASE_URL and GOTRUE_JWT_SECRET. It is read by
        systemd as root and takes precedence over `settings`.
      '';
    };

    settings = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      description = ''
        Non-secret configuration for the auth service. These values end up in
        the world-readable nix store, so put secrets in `environmentFile`.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null;
        message = "services.auth.environmentFile must be set to a file defining DATABASE_URL and GOTRUE_JWT_SECRET.";
      }
    ];

    networking.firewall.allowedTCPPorts = [ cfg.port ];

    users.users.gotrue = {
      isSystemUser = true;
      description = "gotrue service user";
      group = "gotrue";
    };
    users.groups.gotrue = { };

    systemd.services.gotrue = {
      description = "gotrue (auth)";
      wantedBy = [ "multi-user.target" ];
      after = [ "postgresql.service" ];
      serviceConfig = {
        Type = "exec";
        ExecStart = "${cfg.package}/bin/gotrue";
        ExecReload = "${pkgs.coreutils}/bin/kill -USR1 $MAINPID";
        User = "gotrue";
        Group = "gotrue";
        Restart = "always";
        RestartSec = 3;
        MemoryAccounting = true;
        MemoryMax = "50%";
        Slice = "services.slice";
        EnvironmentFile = [
          "${auth_env}"
          "-/etc/gotrue.generated.env"
          "-/etc/gotrue.overrides.env"
        ]
        ++ lib.optional (cfg.environmentFile != null) cfg.environmentFile;
        NoNewPrivileges = true;
        PrivateTmp = true;
        PrivateDevices = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
      unitConfig = {
        StartLimitIntervalSec = 10;
        StartLimitBurst = 5;
      };
    };
  };
}
