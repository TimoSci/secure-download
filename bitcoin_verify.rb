#!/usr/bin/env ruby
# frozen_string_literal: true

# Download and/or verify Bitcoin Core release files against multiple
# independent sources.
#
#   ruby bitcoin_verify.rb --list                                   # files of the latest release
#   ruby bitcoin_verify.rb bitcoin-32.1-x86_64-linux-gnu.tar.gz     # download + verify
#   ruby bitcoin_verify.rb --download-only bitcoin-32.1-arm64-apple-darwin.zip
#   ruby bitcoin_verify.rb --verify-only ~/Downloads/bitcoin-32.1-x86_64-linux-gnu.tar.gz
#   ruby bitcoin_verify.rb --sources          # show effective sources and thresholds
#
# Modes:
#   (default)        download each named file, verify it, and only then move
#                    it into the output directory; a file that fails is deleted
#   --download-only  download into the output directory without any check;
#                    the result is reported as NOT VERIFIED
#   --verify-only    verify files already on disk; they are only read, never
#                    changed, moved or deleted
#
# Bitcoin Core does not have one signing key. Each release directory carries
# SHA256SUMS, listing every file, and SHA256SUMS.asc, which holds one
# signature over that list per builder who reproduced the build. The builders
# trusted by this script are pinned by fingerprint in BUILDERS below.
#
# Checks performed (all must pass for a file to be reported as VERIFIED):
#   1. Builder keys: each pinned builder's key is fetched from every key
#      source (the project's guix.sigs repository, keys.openpgp.org, several
#      keyservers, plus any configured). Expired copies, which lagging
#      keyservers often serve, do not count. A builder is usable only if the
#      guix.sigs repository and at least min_key_sources sources in total, run
#      by min_key_source_operators distinct operators, serve a key with the
#      pinned fingerprint. At least min_builder_signatures builders must be
#      usable.
#   2. Signed checksum lists: SHA256SUMS and SHA256SUMS.asc are fetched from
#      every download source. Every fetched list must carry valid signatures
#      of at least min_builder_signatures usable builders; a builder's
#      signature counts only if it is good under enough copies of that key
#      from step 1 (the same two thresholds), and a wrong signature under any
#      copy fails the run. In addition, each builder's own signed list is
#      fetched from every attestation source (the project's guix.sigs
#      repository); together they form one more list, which needs the same
#      number of builders and in which builders must not contradict each
#      other. At least min_checksum_sources verified lists must contain an
#      entry for the file's name.
#   3. SHA-256: the locally computed hash must equal the entry in every
#      verified list.
#
# Download sources: bitcoincore.org and the GitHub releases of bitcoin/bitcoin
# are built in. Files are downloaded from the first source that has them (or
# the one named with --from); both are asked for the checksum list. Note that
# the GitHub releases of bitcoin/bitcoin currently carry no files, so that
# source is skipped with a warning until they do. The second checksum list
# therefore comes from the guix.sigs attestations.
#
# Configuration works as in the other scripts: built-in sources are always
# used, a YAML file can add more and raise (never lower) thresholds; see
# bitcoin_verify.example.yml. It is read from --config PATH, else
# $BITCOIN_VERIFY_CONFIG, else $XDG_CONFIG_HOME/bitcoin-verify/config.yml
# (~/.config/bitcoin-verify/config.yml). A missing default file is fine.
#
# Web of trust: each verified file is recorded together with the sources and
# builders that checked it. Once you have tried it and it works, run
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

# Builders whose signatures count, by primary key fingerprint. The names are
# the key file names in https://github.com/bitcoin-core/guix.sigs/tree/main/builder-keys
BUILDERS = {
  "achow101" => "152812300785C96444D3334D17565732E08E5E41",
  "benthecarman" => "0AD83877C1F0CD1EE9BD660AD7CC770B81FD22A8",
  "fanquake" => "E777299FC265DD04793070EB944D35F9AC3DB76A",
  "guggero" => "F4FC70F07310028424EFC20A8E4256593F177720",
  "pinheadmz" => "E61773CD6E01040E2F1BD78CE7E2984B6289C93A",
  "sedited" => "A8FC55F3B04BA3146F3492E79303B33A305224CB",
  "Sjors" => "ED9BDF7AD6A55E232E84524257FF9BDBCC301009",
  "willcl-ark" => "67AA5B46E7AF78053167FE343B8F814A784218F8",
}.freeze

# Pages used to find the latest release when --list is given without --release.
DOWNLOAD_PAGE = "https://bitcoincore.org/en/download/"
GITHUB_LATEST = "https://api.github.com/repos/bitcoin/bitcoin/releases/latest"

# Source entries: "name", and exactly one of "url" (HTTPS) or "file" (local
# path). "required: true" makes an unavailable source fatal.
#
# Key sources locate one builder's key; placeholders {builder} and
# {fingerprint}. They also carry an "operator": sources sharing an operator
# count once towards min_key_source_operators.
DEFAULT_KEY_SOURCES = [
  # The project's own list of builder keys. Required: a builder whose pinned
  # key is not published there is not used.
  { "name" => "guix.sigs on GitHub", "operator" => "github", "required" => true,
    "url" => "https://raw.githubusercontent.com/bitcoin-core/guix.sigs/main/builder-keys/{builder}.gpg" },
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

# Download sources locate any file of a release, including SHA256SUMS and
# SHA256SUMS.asc; placeholders {release} (e.g. 32.1) and {file}.
DEFAULT_DOWNLOAD_SOURCES = [
  # https://bitcoincore.org/en/download/
  { "name" => "bitcoincore.org", "url" => "https://bitcoincore.org/bin/bitcoin-core-{release}/{file}" },
  # https://github.com/bitcoin/bitcoin/releases/
  { "name" => "github.com/bitcoin/bitcoin",
    "url" => "https://github.com/bitcoin/bitcoin/releases/download/v{release}/{file}" },
].freeze

# Attestation sources locate ONE builder's own checksum list for a release;
# placeholders {release} and {builder}. The builder's signature over it is
# expected at the same location with ".asc" appended. The lists of all
# builders from one source together form one signed checksum list.
DEFAULT_ATTESTATION_SOURCES = [
  # The project's repository of build attestations. Independent of
  # bitcoincore.org: every builder commits their own signed list here.
  { "name" => "guix.sigs attestations",
    "url" => "https://raw.githubusercontent.com/bitcoin-core/guix.sigs/main/{release}/{builder}/all.SHA256SUMS" },
].freeze

DEFAULT_THRESHOLDS = {
  "min_key_sources" => 3,
  "min_key_source_operators" => 2,
  "min_builder_signatures" => 3,
  "min_checksum_sources" => 2,
}.freeze

SPEC = SecureDownload::Spec.new(
  name: "bitcoin-verify",
  env_var: "BITCOIN_VERIFY_CONFIG",
  sections: {
    "key_sources" => DEFAULT_KEY_SOURCES,
    "download_sources" => DEFAULT_DOWNLOAD_SOURCES,
    "attestation_sources" => DEFAULT_ATTESTATION_SOURCES,
  }.freeze,
  thresholds: DEFAULT_THRESHOLDS,
  locators: %w[url file].freeze,
).freeze

include SecureDownload

# --- Releases -----------------------------------------------------------------

# The release a file belongs to, taken from its name:
# bitcoin-32.1-x86_64-linux-gnu.tar.gz => "32.1"
def release_of(name)
  name[/\Abitcoin-(\d+(?:\.\d+)+)[-.]/, 1] or
    raise VerificationError, "cannot tell the Bitcoin Core release from the file name '#{name}'; " \
                             "pass --release (and --name if the file was renamed)"
end

def check_release!(release)
  return if release.match?(/\A\d+(\.\d+)+\z/)

  raise VerificationError, "invalid release '#{release}' (expected something like 32.1)"
end

# The release offered on bitcoincore.org's download page, cross-checked
# against the latest GitHub release.
def latest_release
  release = http_get(DOWNLOAD_PAGE)[/bitcoin-core-(\d+(?:\.\d+)+)\//, 1] or
    raise VerificationError, "could not find a release on #{DOWNLOAD_PAGE}; pass --release"
  begin
    headers = { "Accept" => "application/vnd.github+json" }
    headers["Authorization"] = "Bearer #{ENV["GITHUB_TOKEN"]}" if ENV["GITHUB_TOKEN"]
    github = JSON.parse(http_get(GITHUB_LATEST, headers: headers))["tag_name"].to_s.delete_prefix("v")
    warn_line "bitcoincore.org offers #{release}, but the latest GitHub release is #{github}" if github != release
  rescue StandardError => e
    warn_line "could not compare with the latest GitHub release (#{e.message})"
  end
  release
end

def source_vars(release, file) = { release: release, file: file }

# Prints the files of a release, from the first download source that has a
# checksum list. The list is not verified here.
def list_files(cfg, release)
  cfg["download_sources"].each do |src|
    puts parse_sha256sums(fetch_source(src, source_vars(release, "SHA256SUMS")).to_s).keys.sort
    log "Files of Bitcoin Core #{release} according to #{src["name"]} (list not verified)"
    return true
  rescue StandardError => e
    source_unavailable(src, e)
  end
  raise VerificationError, "no download source has a checksum list for #{release}"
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

# Returns { builder => { fingerprint:, homes: { key_source_name => gnupg_home } } }
# for the builders whose pinned key is served by enough key sources.
def fetch_builder_keys(cfg, workdir)
  log "[1] Builder keys"
  usable = BUILDERS.each_with_object({}) do |(builder, fingerprint), result|
    dir = File.join(workdir, "builder-#{slug(builder)}")
    FileUtils.mkdir_p(dir)
    homes = fetch_keyrings(cfg, { builder: builder, fingerprint: fingerprint }, dir, fingerprint, label: builder)
    result[builder] = { fingerprint: fingerprint, homes: homes }
  rescue VerificationError => e
    warn_line "#{builder}: not used (#{e.message})"
  end

  min = cfg["thresholds"]["min_builder_signatures"]
  if usable.size < min
    raise VerificationError, "only #{usable.size} of #{BUILDERS.size} builder key(s) usable; need #{min}"
  end

  usable
end

# True if the builder's signature over the list is good under enough copies
# of the builder's key: the same min_key_sources / min_key_source_operators
# that apply to serving the key. Copies under which the signing key has
# expired do not count. A wrong signature under any copy is fatal.
def builder_signed?(cfg, builder, key, sig_paths, sums_path, list_name)
  status = key[:homes].transform_values do |home|
    found = sig_paths.map { |sig| signature_status(home, sig, sums_path, key[:fingerprint]) }
    %i[bad good stale missing].find { |s| found.include?(s) }
  end
  if (bad = status.key(:bad))
    raise VerificationError, "SHA256SUMS from #{list_name} has a BAD signature of #{builder} (key from #{bad})"
  end
  return false if status.values.all?(:missing)

  good = status.select { |_, s| s == :good }.keys
  operators = cfg["key_sources"].select { |s| good.include?(s["name"]) }.map { |s| s["operator"] }.uniq
  enough = good.size >= cfg["thresholds"]["min_key_sources"] &&
           operators.size >= cfg["thresholds"]["min_key_source_operators"]
  unless enough
    warn_line "#{list_name}: signature of #{builder} not counted; it is good under only #{good.size} key " \
              "copies from #{operators.size} operator(s)"
  end
  enough
end

# Fetches each usable builder's own signed checksum list from an attestation
# source. Returns { sums:, signers: } like a download source's list, or nil
# if the source has nothing for this release. sums holds only the files that
# at least min_builder_signatures builders attest to; builders contradicting
# each other, or too few validly signed lists, are fatal.
def fetch_attestations(cfg, src, release, builders, workdir)
  name = src["name"]
  min = cfg["thresholds"]["min_builder_signatures"]
  locator = SPEC.locators.find { |k| src.key?(k) }
  fetched = 0
  attested = builders.each_with_object({}) do |(builder, key), result|
    sums_path = File.join(workdir, "attestation-#{release}-#{slug(name)}-#{slug(builder)}")
    vars = { release: release, builder: builder }
    begin
      fetch_source(src, vars, dest: sums_path)
      fetch_source(src.merge(locator => "#{src[locator]}.asc"), vars, dest: "#{sums_path}.asc")
    rescue StandardError
      next # this builder has not attested to this release here
    end
    fetched += 1
    next unless builder_signed?(cfg, builder, key, split_signatures("#{sums_path}.asc"), sums_path, name)

    result[builder] = parse_sha256sums(File.read(sums_path))
  end
  if fetched.zero?
    source_unavailable(src, VerificationError.new("no attestation of a pinned builder for #{release}"))
    return nil
  end
  if attested.size < min
    raise VerificationError, "#{name}: only #{attested.size} pinned builder(s) have a validly signed " \
                             "attestation (#{attested.keys.join(", ")}); need #{min}"
  end

  count = Hash.new(0)
  merged = attested.each_with_object({}) do |(builder, sums), all|
    sums.each do |file, hash|
      if all.fetch(file, hash) != hash
        raise VerificationError, "#{name}: builders disagree about #{file} (#{builder}: #{hash}, others: #{all[file]})"
      end

      all[file] = hash
      count[file] += 1
    end
  end
  ok "#{name}: #{attested.size} pinned builders attest with their own signed lists (#{attested.keys.join(", ")})"
  { sums: merged.select { |file, _| count[file] >= min }, signers: attested.keys }
end

# Fetches SHA256SUMS and SHA256SUMS.asc from every download source and the
# builders' own lists from every attestation source, and counts the usable
# builders that signed each. Returns { source_name => { sums: { file_name =>
# sha256 }, signers: [builder, ...] } } for the lists that were available.
# A list signed by too few builders is fatal.
def fetch_checksum_lists(cfg, release, builders, workdir)
  log "[2] Signed checksum lists for #{release}"
  lists = fetch_download_lists(cfg, release, builders, workdir)
  cfg["attestation_sources"].each do |src|
    list = fetch_attestations(cfg, src, release, builders, workdir)
    lists[src["name"]] = list if list
  end
  lists
end

def fetch_download_lists(cfg, release, builders, workdir)
  min = cfg["thresholds"]["min_builder_signatures"]
  cfg["download_sources"].each_with_object({}) do |src, lists|
    name = src["name"]
    sums_path = File.join(workdir, "SHA256SUMS-#{release}-#{slug(name)}")
    sig_path = "#{sums_path}.asc"
    begin
      fetch_source(src, source_vars(release, "SHA256SUMS"), dest: sums_path)
      fetch_source(src, source_vars(release, "SHA256SUMS.asc"), dest: sig_path)
    rescue StandardError => e
      source_unavailable(src, e)
      next
    end

    # SHA256SUMS.asc holds one signature per builder.
    sig_paths = split_signatures(sig_path)
    signers = builders.select { |builder, key| builder_signed?(cfg, builder, key, sig_paths, sums_path, name) }.keys
    if signers.size < min
      raise VerificationError, "SHA256SUMS from #{name} is validly signed by only #{signers.size} pinned " \
                               "builder(s) (#{signers.join(", ")}); need #{min}"
    end

    lists[name] = { sums: parse_sha256sums(File.read(sums_path)), signers: signers }
    ok "#{name}: SHA256SUMS signed by #{signers.size} pinned builders (#{signers.join(", ")})"
  end
end

# Returns [sha256, names of the lists that matched].
def check_sha256(cfg, file, name, lists)
  listing = lists.select { |_, list| list[:sums].key?(name) }
  (lists.keys - listing.keys).each { |src| warn_line "#{src}: signed list has no entry for #{name}" }
  min = cfg["thresholds"]["min_checksum_sources"]
  if listing.size < min
    raise VerificationError, "only #{listing.size} signed checksum list(s) contain #{name}; need #{min}"
  end

  log "[3] SHA-256"
  actual = sha256_file(file)
  log "  local: #{actual}"
  listing.each do |src, list|
    expected = list[:sums][name]
    raise VerificationError, "SHA-256 mismatch vs #{src}: expected #{expected}, got #{actual}" unless expected == actual

    ok "matches signed list from #{src}"
  end
  [actual, listing.keys]
end

# Everything that vouched for a verified file, for the web of trust: the
# builders whose signatures counted, the key sources that served their keys
# and the sources of the matching checksum lists.
def checkers_for(cfg, builders, lists, list_names)
  signers = lists.values_at(*list_names).flat_map { |list| list[:signers] }.uniq
  key_sources = builders.values_at(*signers).flat_map { |key| key[:homes].keys }.uniq
  signers.map { |b| checker("openpgp:#{BUILDERS[b]}", "builder #{b}", "builder") } +
    section_checkers(SPEC, cfg, "key_sources", key_sources, "key") +
    section_checkers(SPEC, cfg, "download_sources", list_names, "checksum list") +
    section_checkers(SPEC, cfg, "attestation_sources", list_names, "checksum list")
end

# --- Main ---------------------------------------------------------------------

# State shared by all files of one run: ctx[:cfg], ctx[:opts], ctx[:workdir],
# ctx[:builders] and ctx[:lists] (signed lists per release, fetched once).

def verify(ctx, file, name, release)
  cfg = ctx[:cfg]
  lists = (ctx[:lists][release] ||= fetch_checksum_lists(cfg, release, ctx[:builders], ctx[:workdir]))
  sha256, list_names = check_sha256(cfg, file, name, lists)
  [sha256, checkers_for(cfg, ctx[:builders], lists, list_names)]
end

def download_only(ctx, name)
  log "\n=== #{name} ==="
  release = ctx[:opts][:release] || release_of(name)
  check_release!(release)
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
  check_release!(release)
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
  check_release!(release)
  log "Checking as #{name} of Bitcoin Core #{release}"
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
  o.on("-r", "--release VERSION", "Bitcoin Core release, e.g. 32.1 (default: from the file name)") do |v|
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
    puts "\nbuilders (built in):"
    BUILDERS.each { |builder, fingerprint| puts "  - #{builder}\n      #{fingerprint}" }
  end
  exit 0
end

begin
  if opts[:list]
    release = opts[:release] || latest_release
    check_release!(release)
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
  Dir.mktmpdir("bitcoin-verify") do |workdir|
    ctx = { cfg: cfg, opts: opts, workdir: workdir, lists: {} }
    ctx[:builders] = fetch_builder_keys(cfg, workdir) unless opts[:mode] == :download_only
    results = ARGV.map { |arg| send(opts[:mode], ctx, arg) }
    exit(results.all? ? 0 : 1)
  end
rescue VerificationError => e
  failed_line e.message
  exit 1
end
