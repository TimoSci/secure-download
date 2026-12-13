#!/usr/bin/env ruby
# frozen_string_literal: true

# Download and/or verify Electrum (Bitcoin wallet) release files against
# multiple independent sources.
#
#   ruby electrum_verify.rb --list                            # files of the latest release
#   ruby electrum_verify.rb electrum-4.8.4.dmg                # download + verify
#   ruby electrum_verify.rb --download-only Electrum-4.8.4.tar.gz
#   ruby electrum_verify.rb --verify-only ~/Downloads/electrum-4.8.4-x86_64.AppImage
#   ruby electrum_verify.rb --sources         # show effective sources and thresholds
#
# Modes:
#   (default)        download each named file, verify it, and only then move
#                    it into the output directory; a file that fails is deleted
#   --download-only  download into the output directory without any check;
#                    the result is reported as NOT VERIFIED
#   --verify-only    verify files already on disk; they are only read, never
#                    changed, moved or deleted
#
# Electrum publishes no checksum lists. Its builds are reproducible, and each
# release file is signed directly by several people who built it. Next to
# every file, download.electrum.org has FILE.asc holding all signatures; some
# signers also commit theirs to the project's electrum-signatures repository
# on GitHub. The signers trusted by this script are pinned by fingerprint in
# SIGNERS below.
#
# Checks performed (all must pass for a file to be reported as VERIFIED):
#   1. Signer keys: each pinned signer's key is fetched from every key source
#      (the pubkeys directory of the Electrum repository, keys.openpgp.org,
#      several keyservers, plus any configured). Expired copies do not count.
#      A signer is usable only if the Electrum repository and at least
#      min_key_sources sources in total, run by min_key_source_operators
#      distinct operators, serve a key with the pinned fingerprint. The
#      signers in REQUIRED_SIGNERS must be usable.
#   2. Signatures: FILE.asc is fetched from every download source and each
#      usable signer's own signature from every signature source. A signature
#      counts only if it is good under enough copies of the signer's key from
#      step 1 (the same two thresholds); a wrong signature of a pinned signer
#      from any source fails the run. The file must be signed by every signer
#      in REQUIRED_SIGNERS and by at least min_signers signers in total.
#      Where a valid signature is hosted does not matter, so there is no
#      minimum number of signature sources; more sources can only add signers
#      or expose a wrong signature.
#
# The SHA-256 of a verified file is printed and recorded for the web of trust;
# there is no published hash to compare it with.
#
# Download source: only download.electrum.org is built in (the project warns
# against downloading Electrum from anywhere else and has no GitHub releases).
#
# Configuration works as in the other scripts: built-in sources are always
# used, a YAML file can add more and raise (never lower) thresholds; see
# electrum_verify.example.yml. It is read from --config PATH, else
# $ELECTRUM_VERIFY_CONFIG, else $XDG_CONFIG_HOME/electrum-verify/config.yml
# (~/.config/electrum-verify/config.yml). A missing default file is fine.
#
# Web of trust: each verified file is recorded together with the sources and
# signers that checked it. Once you have tried it and it works, run
# `ruby trust.rb confirm PATH` to raise their scores.
#
# Requires: Ruby (stdlib only), and gpg on PATH unless --download-only.
# Shared helpers (config, HTTPS fetching, GnuPG keyrings, web of trust) live
# in lib/secure_download.rb.

require "fileutils"
require "json"
require "optparse"
require "tmpdir"
require_relative "lib/secure_download"

# Signers whose signatures count, by primary key fingerprint. The names are
# the key file names in https://github.com/spesmilo/electrum/tree/master/pubkeys
# and the ones used in signature file names (FILE.<signer>.asc).
SIGNERS = {
  "ThomasV" => "6694D8DE7BE8EE5631BED9502BD5824B7F9470E6",
  "sombernight_releasekey" => "0EEDCFD5CAFB459067349B23CA9EEEC43DF911DC",
  "Emzy" => "9EDAFF80E080659604F4A76B2EBB056FD847F8A7",
  "felixb_f321x" => "AA0BC6824B397BBA99776E157ED8D82B37192688",
}.freeze

# The project only publishes a file once these two have signed it
# (https://electrum.org, "Release distributables ... need to be signed by at
# least the same two keys"). A file without both signatures fails.
REQUIRED_SIGNERS = %w[ThomasV sombernight_releasekey].freeze

# Pages used to find the latest release when --list is given without --release.
DOWNLOAD_PAGE = "https://electrum.org/"
GITHUB_SIGNATURES = "https://api.github.com/repos/spesmilo/electrum-signatures/contents/"

# Source entries: "name", and exactly one of "url" (HTTPS) or "file" (local
# path). "required: true" makes an unavailable source fatal.
#
# Key sources locate one signer's key; placeholders {signer} and
# {fingerprint}. They also carry an "operator": sources sharing an operator
# count once towards min_key_source_operators.
DEFAULT_KEY_SOURCES = [
  # The project's own copies of the signers' keys. Required: a signer whose
  # pinned key is not published there is not used.
  { "name" => "electrum repository on GitHub", "operator" => "github", "required" => true,
    "url" => "https://raw.githubusercontent.com/spesmilo/electrum/master/pubkeys/{signer}.asc" },
  # Verifying keyserver (keys are published by their owners)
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
# (e.g. 4.8.4) and {file}. The signatures over a file are expected at the
# same location with ".asc" appended, all signers in one file.
DEFAULT_DOWNLOAD_SOURCES = [
  # https://electrum.org/#download
  { "name" => "download.electrum.org", "url" => "https://download.electrum.org/{release}/{file}" },
].freeze

# Signature sources locate ONE signer's signature over a file; placeholders
# {release}, {file} and {signer}.
DEFAULT_SIGNATURE_SOURCES = [
  # The project's repository of signatures, hosted apart from the download
  # server. Not every signer commits there.
  { "name" => "electrum-signatures on GitHub",
    "url" => "https://raw.githubusercontent.com/spesmilo/electrum-signatures/master/" \
             "{release}/{file}/{file}.{signer}.asc" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 3,
  "min_key_source_operators" => 2,
  "min_signers" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "electrum-verify",
  env_var: "ELECTRUM_VERIFY_CONFIG",
  sections: {
    "key_sources" => DEFAULT_KEY_SOURCES,
    "download_sources" => DEFAULT_DOWNLOAD_SOURCES,
    "signature_sources" => DEFAULT_SIGNATURE_SOURCES,
  }.freeze,
  thresholds: DEFAULT_THRESHOLDS,
  locators: %w[url file].freeze,
).freeze

include SecureDownload

# --- Releases -----------------------------------------------------------------

RELEASE = /\d+(?:\.\d+)+(?:[ab]\d+)?/

# The release a file belongs to, taken from its name:
# electrum-4.8.4-x86_64.AppImage => "4.8.4"
def release_of(name)
  name[/\Aelectrum-(?:sourceonly-)?(#{RELEASE})[-.]/i, 1] or
    raise VerificationError, "cannot tell the Electrum release from the file name '#{name}'; " \
                             "pass --release (and --name if the file was renamed)"
end

# File names and releases end up in URLs and in paths of temporary files.
def check_names!(name, release)
  raise VerificationError, "invalid file name '#{name}'" unless name.match?(/\A[\w+-][\w.+-]*\z/)
  return if release.match?(/\A#{RELEASE}\z/)

  raise VerificationError, "invalid release '#{release}' (expected something like 4.8.4)"
end

def newest(versions) = versions.max_by { |v| Gem::Version.new(v) }

# The release offered on electrum.org, cross-checked against the newest
# release in the electrum-signatures repository on GitHub.
def latest_release
  release = newest(http_get(DOWNLOAD_PAGE).scan(%r{download\.electrum\.org/(#{RELEASE})/}).flatten) or
    raise VerificationError, "could not find a release on #{DOWNLOAD_PAGE}; pass --release"
  begin
    headers = { "Accept" => "application/vnd.github+json" }
    headers["Authorization"] = "Bearer #{ENV["GITHUB_TOKEN"]}" if ENV["GITHUB_TOKEN"]
    names = JSON.parse(http_get(GITHUB_SIGNATURES, headers: headers)).map { |e| e["name"] }
    # Pre-releases (4.5.0b1) are not offered on the download page.
    github = newest(names.grep(/\A\d+(\.\d+)+\z/))
    warn_line "electrum.org offers #{release}, but the newest signed release on GitHub is #{github}" if github != release
  rescue StandardError => e
    warn_line "could not compare with the electrum-signatures repository (#{e.message})"
  end
  release
end

def source_vars(release, file) = { release: release, file: file }

# Prints the files of a release, from the directory index of the first
# download source that has one. Nothing is verified here.
def list_files(cfg, release)
  cfg["download_sources"].each do |src|
    index = fetch_source(src, source_vars(release, "")).to_s
    files = index.scan(/href="([\w+-][\w.+-]*)"/).flatten.reject { |f| f.end_with?(".asc") }.uniq
    raise VerificationError, "no file list" if files.empty?

    puts files.sort
    log "Files of Electrum #{release} according to #{src["name"]} (not verified)"
    return true
  rescue StandardError => e
    source_unavailable(src, e)
  end
  raise VerificationError, "no download source has a file list for #{release}"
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

# Returns { signer => { fingerprint:, homes: { key_source_name => gnupg_home } } }
# for the signers whose pinned key is served by enough key sources.
def fetch_keys(cfg, workdir)
  log "[1] Signer keys"
  usable = fetch_signer_keys(cfg, SIGNERS, workdir, var: :signer)
  missing = REQUIRED_SIGNERS - usable.keys
  unless missing.empty?
    raise VerificationError, "the key of required signer(s) #{missing.join(", ")} is not usable"
  end

  min = cfg["thresholds"]["min_signers"]
  raise VerificationError, "only #{usable.size} of #{SIGNERS.size} signer key(s) usable; need #{min}" if usable.size < min

  usable
end

# Fetches the signatures over a file. Returns { source_name => [paths of
# files holding one detached signature each] } for the sources that had any.
def fetch_signatures(cfg, name, release, signers, workdir)
  base = File.join(workdir, "sig-#{slug(name)}")
  found = {}
  cfg["download_sources"].each do |src|
    path = "#{base}-#{slug(src["name"])}.asc"
    fetch_source(src, source_vars(release, "#{name}.asc"), dest: path)
    found[src["name"]] = split_signatures(path)
  rescue StandardError => e
    source_unavailable(src, e)
  end
  cfg["signature_sources"].each do |src|
    paths = signers.keys.flat_map do |signer|
      path = "#{base}-#{slug(src["name"])}-#{slug(signer)}.asc"
      fetch_source(src, source_vars(release, name).merge(signer: signer), dest: path)
      split_signatures(path)
    rescue StandardError
      [] # this signer has no signature for this file here
    end
    if paths.empty?
      source_unavailable(src, VerificationError.new("no signature of a pinned signer for #{name}"))
    else
      found[src["name"]] = paths
    end
  end
  found
end

# Returns { source_name => [signers whose signature from there counts] },
# without the sources that have none, after enforcing REQUIRED_SIGNERS and
# min_signers.
def check_signatures(cfg, file, name, release, signers, workdir)
  log "[2] Signatures over #{name}"
  min = cfg["thresholds"]["min_signers"]
  by_source = fetch_signatures(cfg, name, release, signers, workdir).to_h do |src, sig_paths|
    counted = signers.select { |signer, key| signer_signed?(cfg, signer, key, sig_paths, file, "#{name} (#{src})") }.keys
    if counted.empty?
      warn_line "#{src}: no signature of a pinned signer counts"
    else
      ok "#{src}: good signatures of #{counted.join(", ")}"
    end
    [src, counted]
  end
  by_source.reject! { |_, counted| counted.empty? }

  signed = by_source.values.flatten.uniq
  missing = REQUIRED_SIGNERS - signed
  raise VerificationError, "no valid signature of required signer(s) #{missing.join(", ")}" unless missing.empty?
  if signed.size < min
    raise VerificationError, "validly signed by only #{signed.size} pinned signer(s) (#{signed.join(", ")}); need #{min}"
  end

  ok "signed by #{signed.size} pinned signers (#{signed.join(", ")})"
  by_source
end

# Everything that vouched for a verified file, for the web of trust: the
# signers whose signatures counted, the key sources that served their keys
# and the sources of those signatures.
def checkers_for(cfg, signers, by_source)
  signed = by_source.values.flatten.uniq
  key_sources = signers.values_at(*signed).flat_map { |key| key[:homes].keys }.uniq
  signed.map { |s| checker("openpgp:#{SIGNERS[s]}", "signer #{s}", "signer") } +
    section_checkers(SPEC, cfg, "key_sources", key_sources, "key") +
    section_checkers(SPEC, cfg, "download_sources", by_source.keys, "signature") +
    section_checkers(SPEC, cfg, "signature_sources", by_source.keys, "signature")
end

# --- Main ---------------------------------------------------------------------

# State shared by all files of one run: ctx[:cfg], ctx[:opts], ctx[:workdir]
# and ctx[:signers].

# Returns [sha256, checkers].
def verify(ctx, file, name, release)
  by_source = check_signatures(ctx[:cfg], file, name, release, ctx[:signers], ctx[:workdir])
  sha256 = sha256_file(file)
  log "  SHA-256: #{sha256}"
  [sha256, checkers_for(ctx[:cfg], ctx[:signers], by_source)]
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
  log "Checking as #{name} of Electrum #{release}"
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
  o.on("-r", "--release VERSION", "Electrum release, e.g. 4.8.4 (default: from the file name)") do |v|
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
    puts "\nsigners (built in):"
    SIGNERS.each do |signer, fingerprint|
      required = REQUIRED_SIGNERS.include?(signer) ? " (required)" : ""
      puts "  - #{signer}#{required}#{personal_note(fingerprint)}\n      #{fingerprint}"
    end
  end
  exit 0
end

begin
  if opts[:list]
    release = opts[:release] || latest_release
    check_names!("list", release)
    list_files(cfg, release)
    exit 0
  end

  abort "Usage: #{$PROGRAM_NAME} [options] FILE...  (see --help)" if ARGV.empty?
  if opts[:name] && (opts[:mode] != :verify_only || ARGV.size > 1)
    abort "--name can only be used with --verify-only and a single file"
  end
  require_gpg! unless opts[:mode] == :download_only

  log "Using config #{cfg["path"]}" if cfg["path"]
  FileUtils.mkdir_p(opts[:dir]) unless opts[:mode] == :verify_only
  Dir.mktmpdir("electrum-verify") do |workdir|
    ctx = { cfg: cfg, opts: opts, workdir: workdir }
    ctx[:signers] = fetch_keys(cfg, workdir) unless opts[:mode] == :download_only
    results = ARGV.map { |arg| send(opts[:mode], ctx, arg) }
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
