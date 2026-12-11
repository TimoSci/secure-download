#!/usr/bin/env ruby
# frozen_string_literal: true

# Verify an already downloaded Ubuntu Server or Ubuntu Desktop ISO against
# multiple independent sources. Nothing is downloaded except keys, checksum
# lists and their signatures; the ISO itself is only read, never changed.
#
#   ruby ubuntu_verify.rb ~/Downloads/ubuntu-24.04.3-live-server-amd64.iso
#   ruby ubuntu_verify.rb ubuntu-24.04.3-desktop-amd64.iso ubuntu-26.04-live-server-amd64.iso
#   ruby ubuntu_verify.rb --name ubuntu-24.04.3-desktop-amd64.iso ~/Downloads/renamed.iso
#   ruby ubuntu_verify.rb --sources           # show effective sources and thresholds
#
# Ubuntu does not sign the ISO directly. Each release directory carries a
# SHA256SUMS file listing every image, and SHA256SUMS.gpg, a detached
# signature over that list made with the Ubuntu CD Image signing key.
#
# Checks performed (all must pass for a file to be reported as VERIFIED):
#   1. Signing key fingerprint: pinned below AND must be published on at least
#      one of Ubuntu's own documentation pages (FINGERPRINT_ANCHORS).
#   2. Public key: fetched from every key source (several keyservers, Debian's
#      copy of the ubuntu-keyring package, the local ubuntu-keyring if
#      installed, plus any configured). At least min_key_sources sources, run
#      by min_key_source_operators distinct operators, must serve a key with
#      the pinned fingerprint.
#   3. Signed checksum lists: SHA256SUMS and SHA256SUMS.gpg are fetched from
#      every checksum source (releases.ubuntu.com, cdimage.ubuntu.com,
#      old-releases.ubuntu.com, several mirrors, plus any configured). Every
#      fetched list must carry a valid signature by the pinned key under every
#      key copy from step 2. At least min_checksum_sources verified lists must
#      contain an entry for the ISO's file name.
#   4. SHA-256: the locally computed hash must equal the entry in every
#      verified list.
#
# Configuration works as in prysm_verify.rb: built-in sources are always
# used, a YAML file can add more and raise (never lower) thresholds; see
# ubuntu_verify.example.yml. It is read from --config PATH, else
# $UBUNTU_VERIFY_CONFIG, else $XDG_CONFIG_HOME/ubuntu-verify/config.yml
# (~/.config/ubuntu-verify/config.yml). A missing default file is fine.
#
# Web of trust: each verified ISO is recorded together with the sources that
# checked it. Once you have tried the ISO and it works, run
# `ruby trust.rb confirm PATH` to raise the score of those sources.
#
# Requires: Ruby (stdlib only) and gpg on PATH. Shared helpers (config, HTTPS
# fetching, GnuPG keyrings) live in lib/secure_download.rb.

require "optparse"
require "tmpdir"
require_relative "lib/secure_download"

# "Ubuntu CD Image Automatic Signing Key (2012) <cdimage@ubuntu.com>"
PINNED_FINGERPRINT = "843938DF228D22F7B3742BC0D94AA3F0EFE21092"

# Pages published by Ubuntu that state the fingerprint of the signing key.
# At least one reachable page must contain the pinned fingerprint.
FINGERPRINT_ANCHORS = {
  "ubuntu.com verification tutorial" => "https://ubuntu.com/tutorials/how-to-verify-ubuntu",
  "wiki.ubuntu.com SecurityTeam FAQ" => "https://wiki.ubuntu.com/SecurityTeam/FAQ",
}.freeze

# Source entries: "name", and exactly one of "url" (HTTPS) or "file" (local
# path). Values may contain the placeholders {release} (e.g. 24.04.3),
# {series} (e.g. 24.04) and {fingerprint}. Key sources also carry an
# "operator": sources sharing an operator count once towards
# min_key_source_operators. "required: true" makes an unavailable source fatal.

DEFAULT_KEY_SOURCES = [
  # Public keyservers (Hockeypuck pool; these gossip with each other)
  { "name" => "keyserver.ubuntu.com", "operator" => "hkp-pool",
    "url" => "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgpkeys.eu", "operator" => "hkp-pool",
    "url" => "https://pgpkeys.eu/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  { "name" => "pgp.surf.nl", "operator" => "hkp-pool",
    "url" => "https://pgp.surf.nl/pks/lookup?op=get&options=mr&search=0x{fingerprint}" },
  # Debian's copy of the ubuntu-keyring source package (pinned package version)
  { "name" => "sources.debian.org ubuntu-keyring", "operator" => "debian",
    "url" => "https://sources.debian.org/data/main/u/ubuntu-keyring/2023.11.28.1-0.2/keyrings/ubuntu-archive-keyring.gpg" },
  # Keyring shipped with Ubuntu itself; only present when running on Ubuntu
  { "name" => "local ubuntu-keyring", "operator" => "local",
    "file" => "/usr/share/keyrings/ubuntu-archive-keyring.gpg" },
  # Verifying keyserver (currently serves this key without a user ID, which
  # GnuPG cannot import; used if that ever changes)
  { "name" => "keys.openpgp.org", "operator" => "openpgp.org",
    "url" => "https://keys.openpgp.org/vks/v1/by-fingerprint/{fingerprint}" },
].freeze

# Each entry locates a SHA256SUMS file; its signature is expected at the same
# location with ".gpg" appended.
DEFAULT_CHECKSUM_SOURCES = [
  # Canonical-operated
  { "name" => "releases.ubuntu.com", "url" => "https://releases.ubuntu.com/{release}/SHA256SUMS" },
  { "name" => "cdimage.ubuntu.com", "url" => "https://cdimage.ubuntu.com/releases/{release}/release/SHA256SUMS" },
  { "name" => "old-releases.ubuntu.com", "url" => "https://old-releases.ubuntu.com/releases/{release}/SHA256SUMS" },
  # Third-party mirrors
  { "name" => "mirrors.kernel.org", "url" => "https://mirrors.kernel.org/ubuntu-releases/{release}/SHA256SUMS" },
  { "name" => "ftp.halifax.rwth-aachen.de",
    "url" => "https://ftp.halifax.rwth-aachen.de/ubuntu-releases/{release}/SHA256SUMS" },
  { "name" => "mirror.csclub.uwaterloo.ca",
    "url" => "https://mirror.csclub.uwaterloo.ca/ubuntu-releases/{release}/SHA256SUMS" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 3,
  "min_key_source_operators" => 2,
  "min_checksum_sources" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "ubuntu-verify",
  env_var: "UBUNTU_VERIFY_CONFIG",
  sections: {
    "key_sources" => DEFAULT_KEY_SOURCES,
    "checksum_sources" => DEFAULT_CHECKSUM_SOURCES,
  }.freeze,
  thresholds: DEFAULT_THRESHOLDS,
  locators: %w[url file].freeze,
).freeze

include SecureDownload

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
    raise VerificationError, "no Ubuntu page confirms the pinned fingerprint #{PINNED_FINGERPRINT}"
  end

  confirmed.map { |name, url| checker(url, name, "fingerprint") }
end

# The release directory an image belongs to, taken from its file name:
# ubuntu-24.04.3-live-server-amd64.iso => "24.04.3"
def release_of(name)
  name[/\Aubuntu-(\d+\.\d+(?:\.\d+)*)-/, 1] or
    raise VerificationError, "cannot tell the Ubuntu release from the file name '#{name}'; " \
                             "pass --release (and --name if the file was renamed)"
end

# Parses SHA256SUMS content into { file_name => sha256 }.
def parse_sha256sums(text)
  text.each_line(chomp: true).with_object({}) do |line, sums|
    next if line.strip.empty?

    m = line.match(/\A(\h{64}) [ *](.+)\z/) or raise VerificationError, "malformed SHA256SUMS line: #{line.inspect}"
    hash = m[1].downcase
    raise VerificationError, "conflicting entries for #{m[2]}" if sums.fetch(m[2], hash) != hash

    sums[m[2]] = hash
  end
end

# Fetches SHA256SUMS and SHA256SUMS.gpg from every checksum source and checks
# each signature under every key copy. Returns { source_name => { file_name =>
# sha256 } } for the lists that were available. A list with a bad signature
# is fatal.
def fetch_checksum_lists(cfg, release, homes, workdir)
  log "[3] Signed checksum lists for #{release}"
  vars = { release: release, series: release.split(".").first(2).join("."), fingerprint: PINNED_FINGERPRINT }
  cfg["checksum_sources"].each_with_object({}) do |src, lists|
    name = src["name"]
    locator = SPEC.locators.find { |k| src.key?(k) }
    sums_path = File.join(workdir, "SHA256SUMS-#{release}-#{slug(name)}")
    sig_path = "#{sums_path}.gpg"
    begin
      fetch_source(src, vars, dest: sums_path)
      fetch_source(src.merge(locator => "#{src[locator]}.gpg"), vars, dest: sig_path)
    rescue StandardError => e
      source_unavailable(src, e)
      next
    end

    homes.each do |key_src, home|
      next if signed_by?(home, sig_path, sums_path, PINNED_FINGERPRINT)

      raise VerificationError, "SHA256SUMS from #{name} is NOT validly signed (key from #{key_src})"
    end
    lists[name] = parse_sha256sums(File.read(sums_path))
    ok "#{name}: SHA256SUMS signature valid under #{homes.size} key copies"
  end
end

def check_sha256(cfg, file, name, lists)
  listing = lists.select { |_, sums| sums.key?(name) }
  (lists.keys - listing.keys).each { |src| warn_line "#{src}: signed list has no entry for #{name}" }
  min = cfg["thresholds"]["min_checksum_sources"]
  if listing.size < min
    raise VerificationError, "only #{listing.size} signed checksum list(s) contain #{name}; need #{min}"
  end

  log "[4] SHA-256"
  size = File.size(file)
  log "  hashing #{file} (#{size} bytes)…"
  actual = sha256_file(file)
  log "  local: #{actual}"
  listing.each do |src, sums|
    unless sums[name] == actual
      raise VerificationError, "SHA-256 mismatch vs #{src}: expected #{sums[name]}, got #{actual}"
    end

    ok "matches signed list from #{src}"
  end
  [actual, listing.keys]
end

# --- Main ---------------------------------------------------------------------

# lists_by_release caches the signed lists so several images of one release
# fetch them only once. shared_checkers: the fingerprint and key sources,
# which are checked once per run.
def verify_file(cfg, file, opts, homes, workdir, lists_by_release, shared_checkers)
  log "\n=== #{file} ==="
  raise VerificationError, "not a readable file" unless File.file?(file) && File.readable?(file)

  name = opts[:name] || File.basename(file)
  release = opts[:release] || release_of(name)
  unless release.match?(/\A\d+(\.\d+)+\z/)
    raise VerificationError, "invalid release '#{release}' (expected something like 24.04.3)"
  end

  log "Checking as #{name} of Ubuntu #{release}"
  lists = (lists_by_release[release] ||= fetch_checksum_lists(cfg, release, homes, workdir))
  sha256, list_names = check_sha256(cfg, file, name, lists)
  verified_line "#{file} is #{name}"
  checkers = shared_checkers + section_checkers(SPEC, cfg, "checksum_sources", list_names, "checksum list")
  record_verification(SPEC, file, name, sha256, checkers)
  true
rescue VerificationError => e
  failed_line "#{file}: #{e.message}"
  false
end

opts = { release: nil, name: nil, sources: false, config: nil, no_config: false }
OptionParser.new do |o|
  o.banner = "Usage: #{$PROGRAM_NAME} [options] ISO_FILE..."
  o.on("-r", "--release VERSION", "Ubuntu release, e.g. 24.04.3 (default: from the file name)") { |v| opts[:release] = v }
  o.on("-n", "--name NAME", "Official file name, if the ISO was renamed (single file only)") { |v| opts[:name] = v }
  add_config_options(o, opts, SPEC)
end.parse!

cfg = config_from_options(SPEC, opts)

if opts[:sources]
  print_sources(SPEC, cfg) do
    puts "\nfingerprint anchors (built in):"
    FINGERPRINT_ANCHORS.each { |name, url| puts "  - #{name}\n      #{url}" }
  end
  exit 0
end

abort "Usage: #{$PROGRAM_NAME} [options] ISO_FILE...  (see --help)" if ARGV.empty?
abort "--name can only be used with a single file" if opts[:name] && ARGV.size > 1
require_gpg!

begin
  log "Using config #{cfg["path"]}" if cfg["path"]
  Dir.mktmpdir("ubuntu-verify") do |workdir|
    shared_checkers = check_fingerprint_anchors
    log "[2] Public key sources"
    homes = fetch_keyrings(cfg, { fingerprint: PINNED_FINGERPRINT }, workdir, PINNED_FINGERPRINT)
    lists_by_release = {}
    shared_checkers += section_checkers(SPEC, cfg, "key_sources", homes.keys, "key")
    results = ARGV.map { |f| verify_file(cfg, f, opts, homes, workdir, lists_by_release, shared_checkers) }
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
