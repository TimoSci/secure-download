#!/usr/bin/env ruby
# frozen_string_literal: true

# Download a Prysm release binary and verify it against multiple independent
# sources before it is ever made executable.
#
#   ruby prysm_verify.rb --list
#   ruby prysm_verify.rb beacon-chain-v7.3.1-darwin-arm64 validator-v7.3.1-darwin-arm64
#   ruby prysm_verify.rb --tag v7.3.1 --dir ~/bin prysmctl-v7.3.1-linux-amd64
#   ruby prysm_verify.rb --sources            # show effective sources and thresholds
#
# Checks performed (all must pass, otherwise the download is deleted):
#   1. Signing key fingerprint: pinned below AND must match PRYLABS_SIGNING_KEY
#      in prysm.sh at the release tag on GitHub.
#   2. Public key: fetched from every key source (project site, maintainer's
#      GitHub and Keybase accounts, several keyservers, plus any configured).
#      At least min_key_sources sources, run by min_key_source_operators
#      distinct operators, must serve a key with the pinned fingerprint.
#   3. Signature: every available .sig (GitHub, prysmaticlabs.com mirror, plus
#      any configured) is verified in an isolated GnuPG home per key source.
#      Every (signature, key source) pair must produce VALIDSIG for the pinned key.
#   4. SHA-256: the locally computed hash must equal every available published
#      hash (GitHub .sha256, mirror .sha256, GitHub API digest, plus any configured).
#
# Configuration: the DEFAULT_* sources below are always used. A YAML file can
# add more sources and raise (never lower) thresholds; see
# prysm_verify.example.yml. It is read from --config PATH, else
# $PRYSM_VERIFY_CONFIG, else $XDG_CONFIG_HOME/prysm-verify/config.yml
# (~/.config/prysm-verify/config.yml). A missing default file is fine.
#
# Web of trust: each verified download is recorded together with the sources
# that checked it. Once you have tried the binary and it works, run
# `ruby trust.rb confirm PATH` to raise the score of those sources.
#
# Requires: Ruby (stdlib only) and gpg on PATH. Shared helpers (config, HTTPS
# fetching, GnuPG keyrings) live in lib/secure_download.rb.

require "fileutils"
require "json"
require "optparse"
require "tmpdir"
require_relative "lib/secure_download"

REPO = "OffchainLabs/prysm"
PINNED_FINGERPRINT = "0AE0051D647BA3C1A917AF4072E33E4DF1A5036E"

# Source entries: "name", and exactly one of "url" (HTTPS), "file" (local path)
# or "github_asset" (asset name on the GitHub release). Values may contain the
# placeholders {asset}, {tag} and {fingerprint}. Key sources also carry an
# "operator": sources sharing an operator count once towards
# min_key_source_operators. "required: true" makes an unavailable source fatal.

# The release key belongs to Prysm maintainer Preston Van Loon (prestonvanloon).
DEFAULT_KEY_SOURCES = [
  # Project-operated
  { "name" => "prysmaticlabs.com", "operator" => "prysm",
    "url" => "https://prysmaticlabs.com/releases/pgp_keys.asc" },
  # Maintainer's account on GitHub (keys registered for commit signing)
  { "name" => "github.com/prestonvanloon", "operator" => "github",
    "url" => "https://github.com/prestonvanloon.gpg" },
  # Maintainer's Keybase account (backed by Keybase identity proofs)
  { "name" => "keybase.io/prestonvanloon", "operator" => "keybase",
    "url" => "https://keybase.io/prestonvanloon/pgp_keys.asc" },
  # Public keyservers (Hockeypuck pool; these gossip with each other)
  { "name" => "keyserver.ubuntu.com", "operator" => "hkp-pool",
    "url" => "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgpkeys.eu", "operator" => "hkp-pool",
    "url" => "https://pgpkeys.eu/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgp.surf.nl", "operator" => "hkp-pool",
    "url" => "https://pgp.surf.nl/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  # Verifying keyserver (currently does not carry this key; used if it ever does)
  { "name" => "keys.openpgp.org", "operator" => "openpgp.org",
    "url" => "https://keys.openpgp.org/vks/v1/by-fingerprint/{fingerprint}" },
].freeze

DEFAULT_SIGNATURE_SOURCES = [
  { "name" => "github", "github_asset" => "{asset}.sig" },
  { "name" => "prysmaticlabs.com", "url" => "https://prysmaticlabs.com/releases/{asset}.sig" },
].freeze

# The asset digest reported by the GitHub API is always used in addition to these.
DEFAULT_SHA256_SOURCES = [
  { "name" => "github .sha256", "github_asset" => "{asset}.sha256" },
  { "name" => "prysmaticlabs.com .sha256", "url" => "https://prysmaticlabs.com/releases/{asset}.sha256" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 4,
  "min_key_source_operators" => 3,
  "min_signature_sources" => 2,
  "min_sha256_sources" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "prysm-verify",
  env_var: "PRYSM_VERIFY_CONFIG",
  sections: {
    "key_sources" => DEFAULT_KEY_SOURCES,
    "signature_sources" => DEFAULT_SIGNATURE_SOURCES,
    "sha256_sources" => DEFAULT_SHA256_SOURCES,
  }.freeze,
  thresholds: DEFAULT_THRESHOLDS,
  locators: %w[url file github_asset].freeze,
).freeze

include SecureDownload

# --- GitHub release metadata --------------------------------------------------

def release_assets(tag)
  headers = { "Accept" => "application/vnd.github+json" }
  headers["Authorization"] = "Bearer #{ENV["GITHUB_TOKEN"]}" if ENV["GITHUB_TOKEN"]
  data = JSON.parse(http_get("https://api.github.com/repos/#{REPO}/releases/tags/#{tag}", headers: headers))
  data.fetch("assets").to_h { |a| [a["name"], a] }
end

def binary_names(assets)
  assets.keys.reject { |n| n.end_with?(".sha256", ".sig") }.sort
end

# --- Checks -------------------------------------------------------------------

def check_fingerprint_anchor(tag)
  log "[1] Signing key fingerprint"
  script = http_get("https://raw.githubusercontent.com/#{REPO}/#{tag}/prysm.sh")
  published = script[/PRYLABS_SIGNING_KEY=([0-9A-Fa-f]{40})/, 1]&.upcase
  raise VerificationError, "could not find PRYLABS_SIGNING_KEY in prysm.sh@#{tag}" unless published
  unless published == PINNED_FINGERPRINT
    raise VerificationError, "fingerprint mismatch: pinned #{PINNED_FINGERPRINT}, prysm.sh@#{tag} says #{published}"
  end

  ok "pinned fingerprint matches prysm.sh@#{tag}: #{PINNED_FINGERPRINT}"
  [checker("https://raw.githubusercontent.com/#{REPO}/{tag}/prysm.sh", "prysm.sh on GitHub", "fingerprint")]
end

# Fetches a source entry, resolving "github_asset" against the release assets.
def fetch_release_source(src, vars, assets, dest: nil)
  fetch_source(src, vars, dest: dest) do
    asset_name = expand(src["github_asset"], vars)
    assets.dig(asset_name, "browser_download_url") or
      raise VerificationError, "#{asset_name} is not published on the GitHub release"
  end
end

def fetch_signatures(cfg, vars, assets, workdir)
  sigs = {}
  cfg["signature_sources"].each do |src|
    path = File.join(workdir, "#{vars[:asset]}.#{slug(src["name"])}.sig")
    fetch_release_source(src, vars, assets, dest: path)
    sigs[src["name"]] = path
  rescue StandardError => e
    source_unavailable(src, e)
  end
  min = cfg["thresholds"]["min_signature_sources"]
  raise VerificationError, "only #{sigs.size} signature source(s) available; need #{min}" if sigs.size < min

  sigs
end

def check_signatures(file, sigs, homes)
  log "[3] Signatures"
  sigs.each do |sig_src, sig_path|
    homes.each do |key_src, home|
      unless signed_by?(home, sig_path, file, PINNED_FINGERPRINT)
        raise VerificationError, "signature from #{sig_src} did NOT verify with key from #{key_src}"
      end

      ok "sig from #{sig_src} valid under key from #{key_src}"
    end
  end
end

def check_sha256(cfg, vars, file, assets)
  log "[4] SHA-256"
  actual = sha256_file(file)
  log "  local: #{actual}"

  expected = {}
  cfg["sha256_sources"].each do |src|
    hash = fetch_release_source(src, vars, assets).to_s.split.first.to_s.downcase
    raise VerificationError, "no SHA-256 hex digest found" unless hash.match?(/\A\h{64}\z/)

    expected[src["name"]] = hash
  rescue StandardError => e
    source_unavailable(src, e)
  end
  if (digest = assets.dig(vars[:asset], "digest"))&.start_with?("sha256:")
    expected["github API digest"] = digest.delete_prefix("sha256:").downcase
  end

  min = cfg["thresholds"]["min_sha256_sources"]
  raise VerificationError, "only #{expected.size} SHA-256 source(s) available; need #{min}" if expected.size < min

  expected.each do |src, hash|
    raise VerificationError, "SHA-256 mismatch vs #{src}: expected #{hash}, got #{actual}" unless hash == actual

    ok "matches #{src}"
  end
  [actual, expected.keys]
end

# --- Main ---------------------------------------------------------------------

# shared_checkers: the fingerprint and key sources, which are checked once per run.
def verify_and_install(cfg, name, tag, assets, out_dir, homes, workdir, shared_checkers)
  log "\n=== #{name} ==="
  asset = assets[name] or raise VerificationError, "#{name} is not an asset of #{tag}"
  vars = { asset: name, tag: tag, fingerprint: PINNED_FINGERPRINT }
  part = File.join(workdir, name)
  log "Downloading #{asset["browser_download_url"]} (#{asset["size"]} bytes)"
  http_get(asset["browser_download_url"], dest: part)
  raise VerificationError, "size mismatch" unless File.size(part) == asset["size"]

  sigs = fetch_signatures(cfg, vars, assets, workdir)
  check_signatures(part, sigs, homes)
  sha256, sha256_names = check_sha256(cfg, vars, part, assets)

  dest = File.join(out_dir, name)
  FileUtils.mv(part, dest)
  File.chmod(0o755, dest) unless name.end_with?(".exe")
  verified_line dest
  checkers = shared_checkers +
             section_checkers(SPEC, cfg, "signature_sources", sigs.keys, "signature") +
             section_checkers(SPEC, cfg, "sha256_sources", sha256_names, "sha256")
  if sha256_names.include?("github API digest")
    checkers << checker("prysm-verify:github API digest", "github API digest", "sha256")
  end
  record_verification(SPEC, dest, name, sha256, checkers)
  true
rescue VerificationError => e
  FileUtils.rm_f(part) if part
  failed_line "#{name}: #{e.message}"
  false
end

opts = { tag: "v7.3.1", dir: Dir.pwd, list: false, sources: false, config: nil, no_config: false }
OptionParser.new do |o|
  o.banner = "Usage: #{$PROGRAM_NAME} [options] ASSET_NAME..."
  o.on("-t", "--tag TAG", "Release tag (default #{opts[:tag]})") { |v| opts[:tag] = v }
  o.on("-d", "--dir DIR", "Output directory (default: cwd)") { |v| opts[:dir] = File.expand_path(v) }
  o.on("-l", "--list", "List binaries in the release") { opts[:list] = true }
  add_config_options(o, opts, SPEC)
end.parse!

cfg = config_from_options(SPEC, opts)

if opts[:sources]
  print_sources(SPEC, cfg) { puts "  - github API digest <default>\n      digest field of the release asset" }
  exit 0
end

require_gpg!

begin
  assets = release_assets(opts[:tag])
  if opts[:list] || ARGV.empty?
    puts binary_names(assets)
    exit(opts[:list] ? 0 : 1)
  end

  log "Using config #{cfg["path"]}" if cfg["path"]
  FileUtils.mkdir_p(opts[:dir])
  Dir.mktmpdir("prysm-verify") do |workdir|
    shared_checkers = check_fingerprint_anchor(opts[:tag])
    key_vars = { asset: "", tag: opts[:tag], fingerprint: PINNED_FINGERPRINT }
    log "[2] Public key sources"
    fetch_key = ->(src, vars) { fetch_release_source(src, vars, assets) }
    homes = fetch_keyrings(cfg, key_vars, workdir, PINNED_FINGERPRINT, fetch: fetch_key)
    shared_checkers += section_checkers(SPEC, cfg, "key_sources", homes.keys, "key")
    results = ARGV.map do |n|
      verify_and_install(cfg, n, opts[:tag], assets, opts[:dir], homes, workdir, shared_checkers)
    end
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
