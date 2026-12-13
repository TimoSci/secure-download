# frozen_string_literal: true

require "fileutils"
require "time"
require "yaml"

module SecureDownload
  class TrustError < StandardError; end

  # The personal web of trust: which sources checked which verified download,
  # and how often each source has been "cleared", i.e. it checked a download
  # that the user then tried out and confirmed as working.
  #
  # One YAML file shared by all verification scripts:
  #   sources:   { source_id => { name, role, score, first_cleared, last_cleared } }
  #   downloads: { sha256 => { name, tool, path, verified_at, confirmed_at,
  #                            checked_by: { source_id => { name, role } },
  #                            credited: [source_id, ...],
  #                            revoked: [source_id, ...] } }
  #   keys:      { fingerprint => { name, user_ids, added_at } }
  # "credited" are the sources this download counts for; "revoked" are
  # sources that were credited and later removed from the list. "keys" are
  # PGP keys of people the user knows personally, added by hand.
  #
  # A source is identified by where it fetches from (see
  # SecureDownload#source_id), not by its display name. Scores are a personal
  # record only: nothing in the verification scripts gets less strict because
  # of them.
  class TrustStore
    def self.default_path
      ENV["SECURE_DOWNLOAD_TRUST"] ||
        File.join(ENV.fetch("XDG_DATA_HOME", File.expand_path("~/.local/share")), "secure-download", "trust.yml")
    end

    # Weighted PageRank parameters for web_scores.
    WEB_DAMPING = 0.85
    WEB_ITERATIONS = 100

    attr_reader :path

    def initialize(path = self.class.default_path)
      @path = path
      @data = load
    end

    def sources = @data["sources"]
    def downloads = @data["downloads"]
    def keys = @data["keys"]
    def score(id) = sources.dig(id, "score") || 0

    # Marks a PGP key as belonging to someone the user knows personally.
    # Adding a key again updates its name and user ids. Returns the entry.
    def add_key(fingerprint, name:, user_ids:)
      entry = keys[fingerprint] ||= { "added_at" => now }
      entry.merge!("name" => name, "user_ids" => user_ids)
      save
      entry
    end

    # Fingerprints of the personally known keys whose fingerprint or name
    # equals the term.
    def find_keys(term) = keys.select { |fpr, k| fpr == term.delete(" ").upcase || k["name"] == term }.keys

    # Returns the removed entry, or nil if there is no key with this fingerprint.
    def remove_key(fingerprint)
      entry = keys.delete(fingerprint) or return nil
      save
      entry
    end

    # The name under which the user knows the owner of a signer's key
    # personally, or nil. Signers have ids of the form "openpgp:FINGERPRINT".
    def known_personally(id) = keys.dig(id.to_s.delete_prefix("openpgp:"), "name")

    # Remembers that the file with this hash passed verification and which
    # sources (checkers: [{ "id", "name", "role" }]) took part. Verifying the
    # same file again adds any new sources to the existing record.
    def record_verification(sha256:, name:, tool:, path:, checkers:)
      download = downloads[sha256] ||= { "checked_by" => {}, "credited" => [] }
      download.merge!("name" => name, "tool" => tool, "path" => path, "verified_at" => now)
      checkers.each { |c| download["checked_by"][c["id"]] = c.slice("name", "role") }
      save
    end

    # Sources that checked this download and have not been credited for it yet.
    def uncredited(sha256)
      download = downloads[sha256] or return {}
      download["checked_by"].except(*download["credited"], *download.fetch("revoked", []))
    end

    # Raises the score of every not yet credited source of this download by
    # one. Returns the credited sources as { id => source entry }, or nil if
    # no verified download has this hash.
    def confirm(sha256)
      download = downloads[sha256] or return nil
      credited = uncredited(sha256).to_h do |id, checker|
        entry = sources[id] ||= { "score" => 0, "first_cleared" => now }
        entry.merge!(checker, "score" => entry["score"] + 1, "last_cleared" => now)
        [id, entry]
      end
      download["credited"] |= credited.keys
      download["confirmed_at"] = now unless credited.empty?
      save
      credited
    end

    # How central each source is in the web of trust, as { source_id => 0..100 }
    # relative to the most central source (100).
    #
    # Two sources are linked when both checked the same confirmed download,
    # i.e. they agreed with each other about something that then worked; the
    # link gets stronger with every further such download. Each source's
    # standing is then passed along its links in proportion to their strength
    # (weighted PageRank), so a source ranks high when it has agreed often
    # with many sources that rank high themselves. Unlike the plain score,
    # this depends on who a source agreed with, not just how often.
    def web_scores
      ids = sources.keys
      return {} if ids.empty?

      links = ids.to_h { |id| [id, Hash.new(0)] }
      downloads.each_value do |download|
        (download["credited"] & ids).combination(2) do |a, b|
          links[a][b] += 1
          links[b][a] += 1
        end
      end

      share = 1.0 / ids.size
      rank = ids.to_h { |id| [id, share] }
      WEB_ITERATIONS.times do
        # Standing that is not passed along a link is spread over all sources.
        unlinked = ids.sum { |id| links[id].empty? ? rank[id] : 0.0 }
        passed = ids.to_h { |id| [id, ((1 - WEB_DAMPING) + (WEB_DAMPING * unlinked)) * share] }
        links.each do |from, neighbours|
          strength = neighbours.values.sum
          neighbours.each { |to, weight| passed[to] += WEB_DAMPING * rank[from] * weight / strength }
        end
        rank = passed
      end
      top = rank.values.max
      rank.transform_values { |r| (100 * r / top).round }
    end

    # Ids of the sources in the list whose id or display name equals the term.
    def find_sources(term) = sources.select { |id, s| id == term || s["name"] == term }.keys

    # Drops a source and its score from the list. Returns the removed entry,
    # or nil if there is none with this id. Downloads already confirmed stay
    # credited, so they cannot give the source its score back; only downloads
    # confirmed from now on count for it again.
    def remove(id)
      entry = sources.delete(id) or return nil
      downloads.each_value do |download|
        download["revoked"] = download.fetch("revoked", []) | [id] if download["credited"].delete(id)
      end
      save
      entry
    end

    private

    def now = Time.now.utc.iso8601

    def load
      data = File.exist?(path) ? YAML.safe_load_file(path) : {}
      data ||= {}
      valid = data.is_a?(Hash) && (data.keys - %w[sources downloads keys]).empty? && data.values.all?(Hash)
      raise TrustError, "#{path}: not a trust list written by secure-download" unless valid

      { "sources" => data.fetch("sources", {}), "downloads" => data.fetch("downloads", {}),
        "keys" => data.fetch("keys", {}) }
    rescue Psych::Exception => e
      raise TrustError, "#{path}: #{e.message}"
    end

    # Written to a temporary file first, so an interrupted run cannot leave a
    # half-written trust list behind.
    def save
      FileUtils.mkdir_p(File.dirname(path), mode: 0o700)
      tmp = "#{path}.tmp#{Process.pid}"
      File.write(tmp, YAML.dump(@data), perm: 0o600)
      File.rename(tmp, path)
    rescue SystemCallError => e
      raise TrustError, "cannot write #{path}: #{e.message}"
    end
  end
end
