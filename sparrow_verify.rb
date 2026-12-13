#!/usr/bin/env ruby
# frozen_string_literal: true

# Download and/or verify Sparrow Wallet release files against multiple
# independent sources.
#
#   ruby sparrow_verify.rb --list                               # files of the latest release
#   ruby sparrow_verify.rb Sparrow-2.5.7-aarch64.dmg            # download + verify
#   ruby sparrow_verify.rb --download-only sparrowwallet-2.5.7-x86_64.tar.gz
#   ruby sparrow_verify.rb --verify-only ~/Downloads/Sparrow-2.5.7-aarch64.dmg
#   ruby sparrow_verify.rb --sources          # show effective sources and thresholds
#
# Modes:
#   (default)        download each named file, verify it, and only then move
#                    it into the output directory; a file that fails is deleted
#   --download-only  download into the output directory without any check;
#                    the result is reported as NOT VERIFIED
#   --verify-only    verify files already on disk; they are only read, never
#                    changed, moved or deleted
#
# Every Sparrow release carries a manifest, sparrow-VERSION-manifest.txt,
# listing the SHA-256 of each file, and a signature over it made with the
# developer's key (Craig Raw), pinned below.
#
# Checks performed (all must pass for a file to be reported as VERIFIED):
#   1. Signing key fingerprint: at least one of the project's own pages
#      (FINGERPRINT_ANCHORS) must state the pinned fingerprint.
#   2. Public key: fetched from every key source (keybase.io, keys.openpgp.org,
#      several keyservers, plus any configured). At least min_key_sources
#      sources, run by min_key_source_operators distinct operators, must serve
#      a key with the pinned fingerprint. Expired copies do not count.
#   3. Signed manifest: the manifest and its signature are fetched from every
#      download source. Every fetched manifest must be validly signed under
#      EVERY copy of the key from step 2.
#   4. SHA-256: the locally computed hash must equal the file's entry in
#      every verified manifest and the digest that GitHub's API reports for
#      the release file. Together at least min_checksum_sources of these
#      must be available.
#
# Download source: the GitHub releases of sparrowwallet/sparrow, which is
# where https://sparrowwallet.com/download/ links to.
#
# Configuration works as in the other scripts: built-in sources are always
# used, a YAML file can add more and raise (never lower) thresholds; see
# sparrow_verify.example.yml. It is read from --config PATH, else
# $SPARROW_VERIFY_CONFIG, else $XDG_CONFIG_HOME/sparrow-verify/config.yml
# (~/.config/sparrow-verify/config.yml). A missing default file is fine.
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

# "Craig Raw <craig@sparrowwallet.com>"
PINNED_FINGERPRINT = "D4D0D3202FC06849A257B38DE94618334C674B40"

# Pages published by the project that state the fingerprint of the signing
# key. At least one reachable page must contain the pinned fingerprint.
FINGERPRINT_ANCHORS = {
  "sparrowwallet.com download page" => "https://sparrowwallet.com/download/",
  "sparrow README on GitHub" => "https://raw.githubusercontent.com/sparrowwallet/sparrow/master/README.md",
}.freeze

GITHUB_API = "https://api.github.com/repos/sparrowwallet/sparrow/releases"
GITHUB_DIGEST = "github API digest"

# Source entries: "name", and exactly one of "url" (HTTPS) or "file" (local
# path). "required: true" makes an unavailable source fatal.
#
# Key sources locate the signing key; placeholder {fingerprint}. They also
# carry an "operator": sources sharing an operator count once towards
# min_key_source_operators.
DEFAULT_KEY_SOURCES = [
  # Where the project's download page tells users to get the key
  { "name" => "keybase.io/craigraw", "operator" => "keybase",
    "url" => "https://keybase.io/craigraw/pgp_keys.asc" },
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

# Download sources locate any file of a release, including the manifest
# sparrow-{release}-manifest.txt and its signature (the same name plus
# ".asc"); placeholders {release} (e.g. 2.5.7) and {file}.
DEFAULT_DOWNLOAD_SOURCES = [
  # https://sparrowwallet.com/download/ links here
  { "name" => "github.com/sparrowwallet/sparrow",
    "url" => "https://github.com/sparrowwallet/sparrow/releases/download/{release}/{file}" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 3,
  "min_key_source_operators" => 2,
  "min_checksum_sources" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "sparrow-verify",
  env_var: "SPARROW_VERIFY_CONFIG",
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
# Sparrow-2.5.7-aarch64.dmg, sparrowwallet_2.5.7-1_amd64.deb => "2.5.7"
def release_of(name)
  name[/\Asparrow(?:wallet|server)?[-_](#{RELEASE})[-_.]/i, 1] or
    raise VerificationError, "cannot tell the Sparrow release from the file name '#{name}'; " \
                             "pass --release (and --name if the file was renamed)"
end

# File names and releases end up in URLs and in paths of temporary files.
def check_names!(name, release)
  raise VerificationError, "invalid file name '#{name}'" unless name.match?(/\A[\w+-][\w.+-]*\z/)
  return if release.match?(/\A#{RELEASE}\z/)

  raise VerificationError, "invalid release '#{release}' (expected something like 2.5.7)"
end

def manifest_name(release) = "sparrow-#{release}-manifest.txt"

def github_json(url)
  headers = { "Accept" => "application/vnd.github+json" }
  headers["Authorization"] = "Bearer #{ENV["GITHUB_TOKEN"]}" if ENV["GITHUB_TOKEN"]
  JSON.parse(http_get(url, headers: headers))
end

# { file_name => asset } of a release, according to GitHub's API.
def release_assets(release)
  github_json("#{GITHUB_API}/tags/#{release}").fetch("assets").to_h { |a| [a["name"], a] }
end

# The latest GitHub release, cross-checked against the project's download page.
def latest_release
  release = github_json("#{GITHUB_API}/latest")["tag_name"].to_s
  begin
    page = http_get(FINGERPRINT_ANCHORS.values.first)
    offered = page.scan(%r{releases/download/(#{RELEASE})/}).flatten.max_by { |v| Gem::Version.new(v) }
    warn_line "the latest GitHub release is #{release}, but sparrowwallet.com offers #{offered}" if offered != release
  rescue StandardError => e
    warn_line "could not compare with sparrowwallet.com (#{e.message})"
  end
  release
end

def source_vars(release, file) = { release: release, file: file }

# Prints the files of a release according to GitHub's API. Nothing is verified.
def list_files(release)
  files = release_assets(release).keys.reject { |f| f.start_with?(manifest_name(release)) }
  puts files.sort
  log "Files of Sparrow #{release} according to GitHub (not verified)"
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
    # Pages may print the fingerprint in groups; compare without whitespace.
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
    raise VerificationError, "no Sparrow page confirms the pinned fingerprint #{PINNED_FINGERPRINT}"
  end

  confirmed.map { |name, url| checker(url, name, "fingerprint") }
end

# Fetches the manifest and its signature from every download source.
# Returns { source_name => { file_name => sha256 } } for the sources that
# have it. A manifest that is not validly signed under every key copy is
# fatal.
def fetch_manifests(cfg, release, homes, workdir)
  log "[3] Signed manifest for #{release}"
  manifest = manifest_name(release)
  cfg["download_sources"].each_with_object({}) do |src, manifests|
    name = src["name"]
    path = File.join(workdir, "#{manifest}-#{slug(name)}")
    begin
      fetch_source(src, source_vars(release, manifest), dest: path)
      fetch_source(src, source_vars(release, "#{manifest}.asc"), dest: "#{path}.asc")
    rescue StandardError => e
      source_unavailable(src, e)
      next
    end

    homes.each do |key_src, home|
      next if signed_by?(home, "#{path}.asc", path, PINNED_FINGERPRINT)

      raise VerificationError, "manifest from #{name} is NOT validly signed (key from #{key_src})"
    end
    manifests[name] = parse_sha256sums(File.read(path))
    ok "#{name}: manifest signed by the pinned key under all #{homes.size} key copies"
  end
end

# The SHA-256 GitHub's API reports for a release file, or nil with a warning.
def github_digest(ctx, name, release)
  assets = (ctx[:assets][release] ||= release_assets(release))
  digest = assets.dig(name, "digest").to_s
  return digest.delete_prefix("sha256:").downcase if digest.match?(/\Asha256:\h{64}\z/)

  warn_line "#{GITHUB_DIGEST}: GitHub reports no SHA-256 for #{name}"
  nil
rescue StandardError => e
  warn_line "#{GITHUB_DIGEST}: unavailable (#{e.message})"
  nil
end

# Returns [sha256, names of the manifests that matched, whether GitHub's
# digest matched].
def check_sha256(ctx, file, name, release, manifests)
  listing = manifests.select { |_, sums| sums.key?(name) }
  (manifests.keys - listing.keys).each { |src| warn_line "#{src}: signed manifest has no entry for #{name}" }
  raise VerificationError, "no signed manifest contains #{name}" if listing.empty?

  log "[4] SHA-256"
  expected = listing.transform_values { |sums| sums[name] }
  digest = github_digest(ctx, name, release)
  expected[GITHUB_DIGEST] = digest if digest
  min = ctx[:cfg]["thresholds"]["min_checksum_sources"]
  if expected.size < min
    raise VerificationError, "only #{expected.size} checksum source(s) available (#{expected.keys.join(", ")}); need #{min}"
  end

  actual = sha256_file(file)
  log "  local: #{actual}"
  expected.each do |src, hash|
    raise VerificationError, "SHA-256 mismatch vs #{src}: expected #{hash}, got #{actual}" unless hash == actual

    ok src == GITHUB_DIGEST ? "matches #{src}" : "matches signed manifest from #{src}"
  end
  [actual, listing.keys, !digest.nil?]
end

# --- Main ---------------------------------------------------------------------

# State shared by all files of one run: ctx[:cfg], ctx[:opts], ctx[:workdir],
# ctx[:homes] (key copies), ctx[:checkers] (fingerprint pages and key
# sources), ctx[:manifests] and ctx[:assets] (per release, fetched once).

# Returns [sha256, checkers].
def verify(ctx, file, name, release)
  cfg = ctx[:cfg]
  manifests = (ctx[:manifests][release] ||= fetch_manifests(cfg, release, ctx[:homes], ctx[:workdir]))
  sha256, manifest_names, digest_matched = check_sha256(ctx, file, name, release, manifests)
  checkers = ctx[:checkers] + section_checkers(SPEC, cfg, "download_sources", manifest_names, "signed manifest")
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
  log "Checking as #{name} of Sparrow #{release}"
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
  o.on("-r", "--release VERSION", "Sparrow release, e.g. 2.5.7 (default: from the file name)") do |v|
    opts[:release] = v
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
    puts "\nchecksum sources besides the signed manifests (built in):"
    puts "  - #{GITHUB_DIGEST}\n      digest field of the release file in GitHub's API"
    puts "\nfingerprint anchors (built in):"
    FINGERPRINT_ANCHORS.each { |name, url| puts "  - #{name}\n      #{url}" }
    puts "\nsigning key (built in):\n  - Craig Raw#{personal_note(PINNED_FINGERPRINT)}\n      #{PINNED_FINGERPRINT}"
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
  Dir.mktmpdir("sparrow-verify") do |workdir|
    ctx = { cfg: cfg, opts: opts, workdir: workdir, manifests: {}, assets: {} }
    unless opts[:mode] == :download_only
      ctx[:checkers] = check_fingerprint_anchors
      log "[2] Public key sources"
      ctx[:homes] = fetch_keyrings(cfg, { fingerprint: PINNED_FINGERPRINT }, workdir, PINNED_FINGERPRINT)
      ctx[:checkers] += section_checkers(SPEC, cfg, "key_sources", ctx[:homes].keys, "key")
      ctx[:checkers] << checker("openpgp:#{PINNED_FINGERPRINT}", "signer Craig Raw", "signer")
    end
    results = ARGV.map { |arg| send(opts[:mode], ctx, arg) }
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
