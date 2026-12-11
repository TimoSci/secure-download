# frozen_string_literal: true

# Shared building blocks for the verification scripts in this directory
# (prysm_verify.rb, ubuntu_verify.rb): logging, the additive YAML config,
# HTTPS-only fetching, isolated GnuPG keyrings, signature and SHA-256 helpers.
#
# A script describes itself with a SecureDownload::Spec, then does
# `include SecureDownload` and calls the helpers below.
#
# Requires: Ruby (stdlib only) and gpg on PATH.

require "digest"
require "fileutils"
require "net/http"
require "open3"
require "uri"
require "yaml"
require_relative "secure_download/trust_store"

module SecureDownload
  class VerificationError < StandardError; end
  class ConfigError < StandardError; end

  # What differs between tools:
  #   name          tool name, e.g. "prysm-verify" (config directory, User-Agent)
  #   env_var       environment variable naming a config file
  #   sections      { "key_sources" => [defaults], ... } source lists; a
  #                 "key_sources" section is expected and its entries carry an
  #                 "operator"
  #   thresholds    { "min_..." => Integer } built-in minimums
  #   locators      source fields that say where to fetch from; "url" and
  #                 "file" are handled here, anything else by the block given
  #                 to fetch_source
  Spec = Struct.new(:name, :env_var, :sections, :thresholds, :locators, keyword_init: true)

  # --- Output -----------------------------------------------------------------

  def log(msg) = $stderr.puts(msg)
  def ok(msg) = $stderr.puts("  \e[32m✓\e[0m #{msg}")
  def warn_line(msg) = $stderr.puts("  \e[33m!\e[0m #{msg}")
  def verified_line(msg) = log("\e[32;1mVERIFIED\e[0m #{msg}")
  def failed_line(msg) = log("\e[31;1mFAILED\e[0m #{msg}")

  # --- Configuration ----------------------------------------------------------

  def default_config_path(spec)
    ENV[spec.env_var] ||
      File.join(ENV.fetch("XDG_CONFIG_HOME", File.expand_path("~/.config")), spec.name, "config.yml")
  end

  def validate_source!(spec, section, src, idx, taken)
    where = "#{section}[#{idx}]"
    raise ConfigError, "#{where}: must be a mapping" unless src.is_a?(Hash)

    unknown = src.keys - %w[name operator required] - spec.locators
    raise ConfigError, "#{where}: unknown field(s) #{unknown.join(", ")}" unless unknown.empty?

    name = src["name"]
    raise ConfigError, "#{where}: 'name' is required" unless name.is_a?(String) && !name.strip.empty?
    raise ConfigError, "#{where}: duplicate source name '#{name}'" if taken.include?(name)

    locators = spec.locators.select { |k| src.key?(k) }
    unless locators.size == 1
      raise ConfigError, "#{where} (#{name}): needs exactly one of #{spec.locators.join(", ")}"
    end
    if src["url"] && !src["url"].to_s.start_with?("https://")
      raise ConfigError, "#{where} (#{name}): url must use https://"
    end
    if section == "key_sources"
      op = src["operator"]
      unless op.is_a?(String) && !op.empty?
        raise ConfigError, "#{where} (#{name}): 'operator' is required for key sources"
      end
    elsif src.key?("operator")
      raise ConfigError, "#{where} (#{name}): 'operator' only applies to key_sources"
    end
    unless [nil, true, false].include?(src["required"])
      raise ConfigError, "#{where} (#{name}): 'required' must be true or false"
    end

    taken << name
  end

  # Built-in sources are always kept; a config file can only add sources and
  # raise thresholds. Returns the spec's sections plus "thresholds" and "path"
  # (the file that was read, or nil).
  def load_config(spec, path, explicit:)
    cfg = spec.sections.transform_values(&:dup)
    cfg["thresholds"] = spec.thresholds.dup
    cfg["path"] = nil
    return cfg if path.nil?

    unless File.exist?(path)
      raise ConfigError, "config file not found: #{path}" if explicit

      return cfg
    end

    mode = File.stat(path).mode
    warn_line "config #{path} is writable by group/others; consider chmod 600" if mode.anybits?(0o022)

    data = YAML.safe_load_file(path) || {}
    raise ConfigError, "#{path}: top level must be a mapping" unless data.is_a?(Hash)

    unknown = data.keys - spec.sections.keys - ["thresholds"]
    raise ConfigError, "#{path}: unknown section(s) #{unknown.join(", ")}" unless unknown.empty?

    spec.sections.each do |section, defaults|
      extra = data[section] || []
      raise ConfigError, "#{path}: '#{section}' must be a list" unless extra.is_a?(Array)

      taken = defaults.map { |s| s["name"] }
      extra.each_with_index { |src, i| validate_source!(spec, section, src, i, taken) }
      cfg[section] = defaults + extra.map(&:freeze)
    end

    thresholds = data["thresholds"] || {}
    raise ConfigError, "#{path}: 'thresholds' must be a mapping" unless thresholds.is_a?(Hash)

    thresholds.each do |key, value|
      raise ConfigError, "#{path}: unknown threshold '#{key}'" unless spec.thresholds.key?(key)
      raise ConfigError, "#{path}: threshold '#{key}' must be an integer" unless value.is_a?(Integer)
      if value < spec.thresholds[key]
        raise ConfigError, "#{path}: '#{key}' may only be raised (built-in minimum is #{spec.thresholds[key]})"
      end

      cfg["thresholds"][key] = value
    end

    cfg["path"] = path
    cfg
  end

  # Adds the config-related command line options; they fill opts[:config],
  # opts[:no_config] and opts[:sources].
  def add_config_options(parser, opts, spec)
    parser.on("-c", "--config PATH", "Config file (default: #{default_config_path(spec)})") do |v|
      opts[:config] = File.expand_path(v)
    end
    parser.on("--no-config", "Use built-in default sources only") { opts[:no_config] = true }
    parser.on("--sources", "Print effective sources and thresholds, then exit") { opts[:sources] = true }
  end

  # Loads the config selected by the options above; aborts on a config error.
  def config_from_options(spec, opts)
    path = opts[:no_config] ? nil : (opts[:config] || default_config_path(spec))
    explicit = !opts[:config].nil? || !ENV[spec.env_var].nil?
    load_config(spec, path, explicit: explicit)
  rescue ConfigError, Psych::Exception => e
    abort "\e[31;1mCONFIG ERROR\e[0m #{e.message}"
  end

  # Prints every source and threshold in effect. A block may print extra,
  # non-configurable sources; it runs between the sources and the thresholds.
  def print_sources(spec, cfg)
    puts "Config file: #{cfg["path"] || "(none, built-in defaults only)"}"
    scores = web = {}
    begin
      store = TrustStore.new
      scores = store.sources.transform_values { |s| s["score"] }
      web = store.web_scores
    rescue TrustError => e
      warn_line e.message
    end
    spec.sections.each do |section, defaults|
      puts "\n#{section}:"
      cfg[section].each do |s|
        origin = defaults.include?(s) ? "default" : "config"
        locator = spec.locators.find { |k| s.key?(k) }
        loc = locator == "url" ? s["url"] : "#{locator.tr("_", " ")}: #{s[locator]}"
        op = s["operator"] ? " [#{s["operator"]}]" : ""
        req = s["required"] ? " (required)" : ""
        id = source_id(spec, s)
        cleared = scores[id] ? " cleared #{scores[id]}x, web #{web[id]}" : ""
        puts "  - #{s["name"]}#{op}#{req} <#{origin}>#{cleared}\n      #{loc}"
      end
    end
    yield if block_given?
    puts "\nthresholds:"
    cfg["thresholds"].each { |k, v| puts "  #{k}: #{v}" }
  end

  # --- Fetching ---------------------------------------------------------------

  # HTTPS only, also across redirects. Returns the body, or streams it to dest
  # and returns dest.
  def http_get(url, dest: nil, limit: 10, headers: {})
    raise VerificationError, "too many redirects for #{url}" if limit.zero?

    uri = URI(url)
    raise VerificationError, "refusing non-HTTPS URL #{url}" unless uri.scheme == "https"

    Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 20, read_timeout: 120) do |http|
      req = Net::HTTP::Get.new(uri)
      req["User-Agent"] = "secure-download.rb"
      headers.each { |k, v| req[k] = v }
      http.request(req) do |res|
        case res
        when Net::HTTPRedirection
          return http_get(URI.join(url, res["location"]).to_s, dest: dest, limit: limit - 1, headers: headers)
        when Net::HTTPSuccess
          if dest
            File.open(dest, "wb") { |f| res.read_body { |chunk| f.write(chunk) } }
            return dest
          end
          return res.body
        else
          raise VerificationError, "HTTP #{res.code} for #{url}"
        end
      end
    end
  end

  # Replaces {name} with vars[:name]; unknown placeholders are left as they are.
  def expand(template, vars)
    template.gsub(/\{(\w+)\}/) { vars.fetch(Regexp.last_match(1).to_sym, Regexp.last_match(0)) }
  end

  # Fetches a source entry. Returns the body, or writes to dest and returns
  # dest. For a locator other than "url" or "file" the block is called with
  # the source and must return the HTTPS URL to fetch.
  def fetch_source(src, vars, dest: nil)
    if src["url"]
      http_get(expand(src["url"], vars), dest: dest)
    elsif src["file"]
      path = File.expand_path(expand(src["file"], vars))
      raise VerificationError, "local file not found: #{path}" unless File.file?(path)

      return File.binread(path) unless dest

      FileUtils.cp(path, dest)
      dest
    else
      http_get(yield(src), dest: dest)
    end
  end

  # Logs and skips an unavailable source, unless it is marked required.
  def source_unavailable(src, err)
    raise VerificationError, "required source #{src["name"]} unavailable (#{err.message})" if src["required"]

    warn_line "#{src["name"]}: unavailable (#{err.message})"
  end

  def slug(name) = name.gsub(/[^A-Za-z0-9.-]/, "_")

  # --- GnuPG ------------------------------------------------------------------

  def require_gpg!
    abort "gpg not found on PATH" unless system("gpg", "--version", out: File::NULL, err: File::NULL)
  end

  def gpg(home, *args)
    Open3.capture3("gpg", "--homedir", home, "--batch", "--no-tty", "--no-auto-key-retrieve", *args)
  end

  # Fetches the public key from every key source into its own GnuPG home under
  # workdir. Returns { source_name => gnupg_home } for the sources that served
  # a key with the given fingerprint, after enforcing min_key_sources and
  # min_key_source_operators. `fetch` is called as fetch.(src, vars) and
  # returns the key material.
  def fetch_keyrings(cfg, vars, workdir, fingerprint, fetch: method(:fetch_source))
    homes = {}
    operators = []
    cfg["key_sources"].each do |src|
      name = src["name"]
      begin
        key_material = fetch.call(src, vars)
      rescue StandardError => e
        source_unavailable(src, e)
        next
      end

      home = File.join(workdir, "gnupg-#{slug(name)}")
      FileUtils.mkdir_p(home, mode: 0o700)
      key_file = File.join(workdir, "key-#{slug(name)}.asc")
      File.binwrite(key_file, key_material)
      # import-clean drops third-party signatures.
      gpg(home, "--import-options", "import-clean", "--import", key_file)
      out, = gpg(home, "--with-colons", "--fingerprint", fingerprint)
      fprs = out.lines.select { |l| l.start_with?("fpr:") }.map { |l| l.split(":")[9] }
      if fprs.include?(fingerprint)
        ok "#{name}: serves key #{fingerprint}"
        homes[name] = home
        operators << src["operator"]
      elsif src["required"]
        raise VerificationError, "required key source #{name} did not serve the pinned key"
      else
        warn_line "#{name}: did not serve the pinned key"
      end
    end

    min_sources = cfg["thresholds"]["min_key_sources"]
    min_operators = cfg["thresholds"]["min_key_source_operators"]
    if homes.size < min_sources
      raise VerificationError, "only #{homes.size} key source(s) agreed; need #{min_sources}"
    end
    operators.uniq!
    if operators.size < min_operators
      raise VerificationError,
            "key sources span only #{operators.size} operator(s) (#{operators.join(", ")}); need #{min_operators}"
    end
    ok "#{homes.size} sources from #{operators.size} independent operators agree (#{operators.join(", ")})"

    homes
  end

  # True if the detached signature sig_path over file is a good signature made
  # by the key with the given primary fingerprint, using the keyring in home.
  # Signatures by other keys in the same file are ignored.
  def signed_by?(home, sig_path, file, fingerprint)
    out, = gpg(home, "--status-fd", "1", "--verify", sig_path, file)
    status = out.lines.select { |l| l.start_with?("[GNUPG:] ") }.map(&:split)
    # GOODSIG <key id or fingerprint of the signing (sub)key> <user id>
    good = status.select { |f| f[1] == "GOODSIG" }.map { |f| f[2] }
    # VALIDSIG <signing-fpr> ... <primary-fpr> (last field)
    status.any? do |f|
      f[1] == "VALIDSIG" && f.last == fingerprint && good.any? { |id| f[2].end_with?(id) }
    end
  end

  # --- Web of trust -----------------------------------------------------------

  # Identifies a source in the trust list by where it fetches from, so that
  # renaming a source keeps its score and reusing a name does not inherit one.
  # The same URL used by two tools is the same source.
  def source_id(spec, src)
    if src["url"]
      src["url"]
    elsif src["file"]
      "file:#{File.expand_path(src["file"])}"
    else
      locator = spec.locators.find { |k| src.key?(k) }
      "#{spec.name}:#{locator}:#{src[locator]}"
    end
  end

  # A source that took part in a successful check, as stored in the trust list.
  def checker(id, name, role) = { "id" => id, "name" => name, "role" => role }

  # Checkers for the sources of a config section with the given names.
  def section_checkers(spec, cfg, section, names, role)
    cfg[section].select { |s| names.include?(s["name"]) }.map { |s| checker(source_id(spec, s), s["name"], role) }
  end

  # Remembers a verified download and the sources that checked it, so that
  # `trust.rb confirm` can credit them later. Warns when every one of those
  # sources still has score zero, i.e. the result rests entirely on sources
  # that have never been cleared. A problem with the trust list
  # is reported but never turns a successful verification into a failure.
  def record_verification(spec, path, name, sha256, checkers)
    store = TrustStore.new
    store.record_verification(sha256: sha256, name: name, tool: spec.name, path: File.expand_path(path),
                              checkers: checkers)
    if checkers.all? { |c| store.score(c["id"]).zero? }
      warn_line "none of the #{checkers.size} sources that checked this download has a score in your " \
                "web of trust yet"
    end
    pending = store.uncredited(sha256).size
    if pending.zero?
      log "  You already confirmed this download; all #{checkers.size} sources are credited for it."
    else
      log "  Checked by #{checkers.size} sources. Once you have tried it and it works, credit them with:"
      log "    ruby #{File.expand_path("../trust.rb", __dir__)} confirm #{File.expand_path(path)}"
    end
  rescue TrustError => e
    warn_line "not recorded in the trust list: #{e.message}"
  end

  # --- Hashing ----------------------------------------------------------------

  def sha256_file(path) = Digest::SHA256.file(path).hexdigest
end
