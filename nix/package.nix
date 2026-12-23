{
  flake,
  inputs,
  pkgs,
  ...
}:
let
  filter = inputs.nix-filter.lib;
  version = "2.199.0";
  # go.mod requires Go 1.27.5, which nixpkgs lacks; drop once it ships.
  go = pkgs.go.overrideAttrs (_: rec {
    version = "1.27.5";
    src = pkgs.fetchurl {
      url = "https://go.dev/dl/go${version}.src.tar.gz";
      hash = "sha256-cri6xmlmaxpycG8HA7q/iTbzFhg6/UzcR5rbKlmzR3k=";
    };
  });
in
(pkgs.buildGoModule.override { inherit go; }) {
  pname = "supabase-auth";
  inherit version;
  src = filter {
    root = flake;
    include = [
      (filter.matchExt "go")
      "go.mod"
      "go.sum"
      "client"
      "cmd"
      "internal"
      "migrations"
      "tools"
    ];
  };

  vendorHash = "sha256-qsnwdiCDFiDsU0DSycz23u4/C51KZWbk+PA9m5+PU0g=";

  ldflags = [ "-X github.com/supabase/auth/internal/utilities.Version=v${version}" ];

  buildFlags = [
    "-tags"
    "netgo"
  ];

  # tests need a postgresql tcp connection, unavailable in the sandbox
  doCheck = false;

  subPackages = [ "." ];

  postInstall = ''
    mv $out/bin/auth $out/bin/gotrue
  '';
}
