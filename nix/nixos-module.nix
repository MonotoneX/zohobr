{ self }:
{ config, lib, pkgs, ... }:

let
  cfg = config.services.zohobr;
in
{
  options.services.zohobr = {
    enable = lib.mkEnableOption "zohobr local IMAP/SMTP bridge for Zoho Mail (systemd user service)";

    package = lib.mkOption {
      type = lib.types.package;
      default = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
      description = "The zohobr package to use.";
    };

    configFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional explicit path to config.toml (defaults to ~/.config/zohobr/config.toml).";
    };

    logLevel = lib.mkOption {
      type = lib.types.str;
      default = "zohobr=info";
      description = "RUST_LOG filter for zohobr.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    systemd.user.services.zohobr = {
      description = "zohobr - Local IMAP/SMTP bridge for Zoho Mail";
      wantedBy = [ "graphical-session.target" ];
      after = [ "graphical-session.target" "network-online.target" ];
      serviceConfig = {
        ExecStart =
          if cfg.configFile != null then
            "${cfg.package}/bin/zohobr --config ${cfg.configFile} serve"
          else
            "${cfg.package}/bin/zohobr serve";
        Restart = "on-failure";
        RestartSec = "5s";
        Environment = [
          "RUST_LOG=${cfg.logLevel}"
        ];
      };
    };
  };
}
