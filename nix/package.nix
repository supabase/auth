{
  flake,
  inputs,
  pkgs,
  ...
}:
let
  filter = inputs.nix-filter.lib;
  version = "2.199.0";
  # go.mod requires Go 1.27.5, newer than the Go in nixpkgs. Drop this
  # override once nixpkgs ships Go 1.27.5.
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

  # Same version stamp as the Makefile, so the binary reports its release.
  ldflags = [ "-X github.com/supabase/auth/internal/utilities.Version=v${version}" ];

  buildFlags = [
    "-tags"
    "netgo"
  ];

  # we cannot run test in the sandbox as tests rely on postgresql tcp connection
  doCheck = false;

  subPackages = [ "." ];

  postInstall = ''
    mv $out/bin/auth $out/bin/gotrue
  '';
}
