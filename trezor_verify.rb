#!/usr/bin/env ruby
# frozen_string_literal: true

# Download and/or verify Trezor Suite desktop app files against multiple
# independent sources.
#
#   ruby trezor_verify.rb --list                                   # files of the latest release
#   ruby trezor_verify.rb Trezor-Suite-26.11.2-mac-arm64.dmg       # download + verify
#   ruby trezor_verify.rb --download-only Trezor-Suite-26.11.2-linux-x86_64.AppImage
#   ruby trezor_verify.rb --verify-only ~/Downloads/Trezor-Suite-26.11.2-mac-arm64.dmg
#   ruby trezor_verify.rb --sources           # show effective sources and thresholds
#
# Modes:
#   (default)        download each named file, verify it, and only then move
#                    it into the output directory; a file that fails is deleted
#   --download-only  download into the output directory without any check;
#                    the result is reported as NOT VERIFIED
#   --verify-only    verify files already on disk; they are only read, never
#                    changed, moved or deleted
#
# Every Trezor Suite desktop file has a detached signature, FILE.asc, made
# with the "SatoshiLabs 2021 Signing Key", pinned below. Trezor publishes no
# signed checksum list.
#
# Checks performed (all must pass for a file to be reported as VERIFIED):
#   1. Signing key fingerprint: at least one of Trezor's own pages
#      (FINGERPRINT_ANCHORS) must state the pinned fingerprint.
#   2. Public key: fetched from every key source (trezor.io, Trezor's
#      webwallet-data repository on GitHub, keys.openpgp.org, several
#      keyservers, plus any configured). At least min_key_sources sources,
#      run by min_key_source_operators distinct operators, must serve a key
#      with the pinned fingerprint. Expired copies do not count.
#   3. Signatures: FILE.asc is fetched from every download source. At least
#      min_signature_sources must have it, and every fetched signature must
#      be good under EVERY copy of the key from step 2.
#   4. SHA-256: the locally computed hash must equal the digest that GitHub's
#      API reports for the release file. This digest is not signed; if the
#      API is unavailable the step is skipped with a warning.
#
# Download sources: data.trezor.io, which https://trezor.io/trezor-suite
# downloads from, and the GitHub releases of trezor/trezor-suite. Files are
# downloaded from the first source that has them (or the one named with
# --from); both are asked for the signature.
#
# Configuration works as in the other scripts: built-in sources are always
# used, a YAML file can add more and raise (never lower) thresholds; see
# trezor_verify.example.yml. It is read from --config PATH, else
# $TREZOR_VERIFY_CONFIG, else $XDG_CONFIG_HOME/trezor-verify/config.yml
# (~/.config/trezor-verify/config.yml). A missing default file is fine.
#
# Web of trust: each verified file is recorded together with the sources
# that checked it. Once you have tried it and it works, run
# `ruby trust.rb confirm PATH` to raise their scores.
#
# Set GITHUB_TOKEN to avoid GitHub API rate limits.
#
# Requires: Ruby (stdlib only), and gpg on PATH unless --download-only.
# Shared helpers (config, HTTPS fetching, GnuPG keyrings, web of trust) live
# in lib/secure_download.rb.

require "fileutils"
require "json"
require "optparse"
require "tmpdir"
require_relative "lib/secure_download"

# "SatoshiLabs 2021 Signing Key"
PINNED_FINGERPRINT = "EB483B26B078A4AA1B6F425EE21B6950A2ECB65C"

# Pages published by Trezor that state the fingerprint of the signing key.
# At least one reachable page must contain the pinned fingerprint.
FINGERPRINT_ANCHORS = {
  "trezor.io guide on verifying Trezor Suite" => "https://trezor.io/learn/a/download-verify-trezor-suite-app",
}.freeze

LATEST_PAGE = "https://data.trezor.io/suite/releases/desktop/latest/latest-linux.yml"
GITHUB_API = "https://api.github.com/repos/trezor/trezor-suite/releases"
GITHUB_DIGEST = "github API digest"

# Source entries: "name", and exactly one of "url" (HTTPS) or "file" (local
# path). "required: true" makes an unavailable source fatal.
#
# Key sources locate the signing key; placeholder {fingerprint}. They also
# carry an "operator": sources sharing an operator count once towards
# min_key_source_operators.
DEFAULT_KEY_SOURCES = [
  # Where Trezor's guide tells users to get the key
  { "name" => "trezor.io", "operator" => "trezor",
    "url" => "https://trezor.io/security/satoshilabs-2021-signing-key.asc" },
  # Trezor's data repository on GitHub
  { "name" => "trezor/webwallet-data on GitHub", "operator" => "github",
    "url" => "https://raw.githubusercontent.com/trezor/webwallet-data/master/security/" \
             "satoshilabs-2021-signing-key.asc" },
  # Verifying keyserver (currently serves this key without a user ID, which
  # GnuPG cannot import; used if that ever changes)
  { "name" => "keys.openpgp.org", "operator" => "openpgp.org",
    "url" => "https://keys.openpgp.org/vks/v1/by-fingerprint/{fingerprint}" },
  # Public keyservers (Hockeypuck pool; these gossip with each other)
  { "name" => "keyserver.ubuntu.com", "operator" => "hkp-pool",
    "url" => "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgpkeys.eu", "operator" => "hkp-pool",
    "url" => "https://pgpkeys.eu/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgp.surf.nl", "operator" => "hkp-pool",
    "url" => "https://pgp.surf.nl/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
].freeze

# Download sources locate any file of a release; placeholders {release}
# (e.g. 26.11.2) and {file}. The signature over a file is expected at the
# same location with ".asc" appended.
DEFAULT_DOWNLOAD_SOURCES = [
  # https://trezor.io/trezor-suite downloads from here
  { "name" => "data.trezor.io", "url" => "https://data.trezor.io/suite/releases/desktop/v{release}/{file}" },
  { "name" => "github.com/trezor/trezor-suite",
    "url" => "https://github.com/trezor/trezor-suite/releases/download/v{release}/{file}" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 3,
  "min_key_source_operators" => 2,
  "min_signature_sources" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "trezor-verify",
  env_var: "TREZOR_VERIFY_CONFIG",
  sections: {
    "key_sources" => DEFAULT_KEY_SOURCES,
    "download_sources" => DEFAULT_DOWNLOAD_SOURCES,
  }.freeze,
  thresholds: DEFAULT_THRESHOLDS,
  locators: %w[url file].freeze,
).freeze

include SecureDownload

# --- Releases -----------------------------------------------------------------

RELEASE = /\d+\.\d+\.\d+/

# The release a file belongs to, taken from its name:
# Trezor-Suite-26.11.2-mac-arm64.dmg => "26.11.2"
def release_of(name)
  name[/\ATrezor-Suite-(#{RELEASE})-/i, 1] or
    raise VerificationError, "cannot tell the Trezor Suite release from the file name '#{name}'; " \
                             "pass --release (and --name if the file was renamed)"
end

# File names and releases end up in URLs and in paths of temporary files.
def check_names!(name, release)
  raise VerificationError, "invalid file name '#{name}'" unless name.match?(/\A[\w+-][\w.+-]*\z/)
  return if release.match?(/\A#{RELEASE}\z/)

  raise VerificationError, "invalid release '#{release}' (expected something like 26.11.2)"
end

def github_json(url)
  headers = { "Accept" => "application/vnd.github+json" }
  headers["Authorization"] = "Bearer #{ENV["GITHUB_TOKEN"]}" if ENV["GITHUB_TOKEN"]
  JSON.parse(http_get(url, headers: headers))
end

# { file_name => asset } of a release, according to GitHub's API.
def release_assets(release)
  github_json("#{GITHUB_API}/tags/v#{release}").fetch("assets").to_h { |a| [a["name"], a] }
end

# The release Trezor's download server offers as latest, cross-checked
# against the latest GitHub release.
def latest_release
  release = http_get(LATEST_PAGE)[/^version:\s*(#{RELEASE})\s*$/, 1] or
    raise VerificationError, "could not find the latest release on data.trezor.io; pass --release"
  begin
    github = github_json("#{GITHUB_API}/latest")["tag_name"].to_s.delete_prefix("v")
    warn_line "data.trezor.io offers #{release}, but the latest GitHub release is #{github}" if github != release
  rescue StandardError => e
    warn_line "could not compare with the latest GitHub release (#{e.message})"
  end
  release
end

def source_vars(release, file) = { release: release, file: file }

# Prints the files of a release according to GitHub's API, without the
# signatures and the auto-updater's files. Nothing is verified.
def list_files(release)
  puts release_assets(release).keys.reject { |f| f.match?(/\.(asc|yml|blockmap)\z/) }.sort
  log "Files of Trezor Suite #{release} according to GitHub (not verified)"
end

# --- Download -----------------------------------------------------------------

# Downloads a release file to dest from the first download source that has
# it, or only from the source named by `from`.
def download(cfg, name, release, dest, from)
  sources = cfg["download_sources"].select { |s| from.nil? || s["name"] == from }
  raise VerificationError, "no download source is named '#{from}' (see --sources)" if sources.empty?

  sources.each do |src|
    log "Downloading #{name} from #{src["name"]}"
    fetch_source(src, source_vars(release, name), dest: dest)
    log "  #{File.size(dest)} bytes"
    return src["name"]
  rescue StandardError => e
    source_unavailable(src, e)
  end
  raise VerificationError, "#{name} could not be downloaded from any source"
end

# --- Checks -------------------------------------------------------------------

def check_fingerprint_anchors
  log "[1] Signing key fingerprint"
  confirmed = FINGERPRINT_ANCHORS.select do |name, url|
    # Pages print the fingerprint in groups of four; compare without whitespace.
    page = http_get(url).gsub(/(&nbsp;|\s)+/, "").upcase
    if page.include?(PINNED_FINGERPRINT)
      ok "pinned fingerprint is published by #{name}"
      true
    else
      warn_line "#{name}: does not mention the pinned fingerprint"
      false
    end
  rescue StandardError => e
    warn_line "#{name}: unavailable (#{e.message})"
    false
  end
  if confirmed.empty?
    raise VerificationError, "no Trezor page confirms the pinned fingerprint #{PINNED_FINGERPRINT}"
  end

  confirmed.map { |name, url| checker(url, name, "fingerprint") }
end

# Fetches FILE.asc from every download source and checks each against every
# key copy. Returns the names of the sources whose signature verified. A
# signature that does not verify is fatal.
def check_signatures(cfg, file, name, release, homes, workdir)
  log "[3] Signatures over #{name}"
  verified = cfg["download_sources"].filter_map do |src|
    sig = File.join(workdir, "#{name}-#{slug(src["name"])}.asc")
    begin
      fetch_source(src, source_vars(release, "#{name}.asc"), dest: sig)
    rescue StandardError => e
      source_unavailable(src, e)
      next
    end

    homes.each do |key_src, home|
      next if signed_by?(home, sig, file, PINNED_FINGERPRINT)

      raise VerificationError, "signature from #{src["name"]} did NOT verify with key from #{key_src}"
    end
    ok "#{src["name"]}: signature good under all #{homes.size} key copies"
    src["name"]
  end

  min = cfg["thresholds"]["min_signature_sources"]
  if verified.size < min
    raise VerificationError, "only #{verified.size} signature source(s) available (#{verified.join(", ")}); need #{min}"
  end

  verified
end

# The SHA-256 GitHub's API reports for a release file, or nil with a warning.
def github_digest(ctx, name, release)
  assets = (ctx[:assets][release] ||= release_assets(release))
  digest = assets.dig(name, "digest").to_s
  return digest.delete_prefix("sha256:").downcase if digest.match?(/\Asha256:\h{64}\z/)

  warn_line "#{GITHUB_DIGEST}: GitHub reports no SHA-256 for #{name}; not compared"
  nil
rescue StandardError => e
  warn_line "#{GITHUB_DIGEST}: unavailable (#{e.message}); not compared"
  nil
end

# Returns [sha256, whether GitHub's digest matched].
def check_sha256(ctx, file, name, release)
  log "[4] SHA-256"
  actual = sha256_file(file)
  log "  local: #{actual}"
  expected = github_digest(ctx, name, release) or return [actual, false]
  unless expected == actual
    raise VerificationError, "SHA-256 mismatch vs #{GITHUB_DIGEST}: expected #{expected}, got #{actual}"
  end

  ok "matches #{GITHUB_DIGEST}"
  [actual, true]
end

# --- Main ---------------------------------------------------------------------

# State shared by all files of one run: ctx[:cfg], ctx[:opts], ctx[:workdir],
# ctx[:homes] (key copies), ctx[:checkers] (fingerprint pages, key sources
# and the signing key) and ctx[:assets] (per release, fetched once).

# Returns [sha256, checkers].
def verify(ctx, file, name, release)
  cfg = ctx[:cfg]
  sig_sources = check_signatures(cfg, file, name, release, ctx[:homes], ctx[:workdir])
  sha256, digest_matched = check_sha256(ctx, file, name, release)
  checkers = ctx[:checkers] + section_checkers(SPEC, cfg, "download_sources", sig_sources, "signature")
  checkers << checker("#{SPEC.name}:#{GITHUB_DIGEST}", GITHUB_DIGEST, "sha256") if digest_matched
  [sha256, checkers]
end

def download_only(ctx, name)
  log "\n=== #{name} ==="
  release = ctx[:opts][:release] || release_of(name)
  check_names!(name, release)
  part = File.join(ctx[:workdir], name)
  download(ctx[:cfg], name, release, part, ctx[:opts][:from])
  dest = File.join(ctx[:opts][:dir], name)
  FileUtils.mv(part, dest)
  log "\e[33;1mDOWNLOADED, NOT VERIFIED\e[0m #{dest}"
  log "  Verify it with: ruby #{File.expand_path($PROGRAM_NAME)} --verify-only #{dest}"
  true
rescue VerificationError => e
  FileUtils.rm_f(part) if part
  failed_line "#{name}: #{e.message}"
  false
end

def download_and_verify(ctx, name)
  log "\n=== #{name} ==="
  release = ctx[:opts][:release] || release_of(name)
  check_names!(name, release)
  part = File.join(ctx[:workdir], name)
  download(ctx[:cfg], name, release, part, ctx[:opts][:from])
  sha256, checkers = verify(ctx, part, name, release)
  dest = File.join(ctx[:opts][:dir], name)
  FileUtils.mv(part, dest)
  verified_line dest
  record_verification(SPEC, dest, name, sha256, checkers)
  true
rescue VerificationError => e
  FileUtils.rm_f(part) if part
  failed_line "#{name}: #{e.message}"
  false
end

def verify_only(ctx, file)
  log "\n=== #{file} ==="
  raise VerificationError, "not a readable file" unless File.file?(file) && File.readable?(file)

  name = ctx[:opts][:name] || File.basename(file)
  release = ctx[:opts][:release] || release_of(name)
  check_names!(name, release)
  log "Checking as #{name} of Trezor Suite #{release}"
  sha256, checkers = verify(ctx, file, name, release)
  verified_line "#{file} is #{name}"
  record_verification(SPEC, file, name, sha256, checkers)
  true
rescue VerificationError => e
  failed_line "#{file}: #{e.message}"
  false
end

opts = { mode: :download_and_verify, release: nil, name: nil, dir: Dir.pwd, from: nil, list: false,
         sources: false, config: nil, no_config: false }
OptionParser.new do |o|
  o.banner = "Usage: #{$PROGRAM_NAME} [options] FILE_NAME...          download and verify\n" \
             "       #{$PROGRAM_NAME} --download-only FILE_NAME...      download without verifying\n" \
             "       #{$PROGRAM_NAME} --verify-only PATH...             verify files already on disk"
  o.on("--download-only", "Download only; the files are NOT verified") { opts[:mode] = :download_only }
  o.on("--verify-only", "Verify existing files; nothing is downloaded or changed") { opts[:mode] = :verify_only }
  o.on("-r", "--release VERSION", "Trezor Suite release, e.g. 26.11.2 (default: from the file name)") do |v|
    opts[:release] = v.delete_prefix("v")
  end
  o.on("-d", "--dir DIR", "Output directory for downloads (default: cwd)") { |v| opts[:dir] = File.expand_path(v) }
  o.on("-f", "--from SOURCE", "Download only from this download source") { |v| opts[:from] = v }
  o.on("-n", "--name NAME", "With --verify-only: official file name, if the file was renamed") do |v|
    opts[:name] = v
  end
  o.on("-l", "--list", "List the files of a release (default: the latest)") { opts[:list] = true }
  add_config_options(o, opts, SPEC)
end.parse!

cfg = config_from_options(SPEC, opts)

if opts[:sources]
  print_sources(SPEC, cfg) do
    puts "\nchecksum source (built in, not signed):"
    puts "  - #{GITHUB_DIGEST}\n      digest field of the release file in GitHub's API"
    puts "\nfingerprint anchors (built in):"
    FINGERPRINT_ANCHORS.each { |name, url| puts "  - #{name}\n      #{url}" }
    puts "\nsigning key (built in):"
    puts "  - SatoshiLabs 2021 Signing Key#{personal_note(PINNED_FINGERPRINT)}\n      #{PINNED_FINGERPRINT}"
  end
  exit 0
end

begin
  if opts[:list]
    release = opts[:release] || latest_release
    check_names!("list", release)
    list_files(release)
    exit 0
  end

  abort "Usage: #{$PROGRAM_NAME} [options] FILE...  (see --help)" if ARGV.empty?
  if opts[:name] && (opts[:mode] != :verify_only || ARGV.size > 1)
    abort "--name can only be used with --verify-only and a single file"
  end
  require_gpg! unless opts[:mode] == :download_only

  log "Using config #{cfg["path"]}" if cfg["path"]
  FileUtils.mkdir_p(opts[:dir]) unless opts[:mode] == :verify_only
  Dir.mktmpdir("trezor-verify") do |workdir|
    ctx = { cfg: cfg, opts: opts, workdir: workdir, assets: {} }
    unless opts[:mode] == :download_only
      ctx[:checkers] = check_fingerprint_anchors
      log "[2] Public key sources"
      ctx[:homes] = fetch_keyrings(cfg, { fingerprint: PINNED_FINGERPRINT }, workdir, PINNED_FINGERPRINT)
      ctx[:checkers] += section_checkers(SPEC, cfg, "key_sources", ctx[:homes].keys, "key")
      ctx[:checkers] << checker("openpgp:#{PINNED_FINGERPRINT}", "signer SatoshiLabs", "signer")
    end
    results = ARGV.map { |arg| send(opts[:mode], ctx, arg) }
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
