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
  #                            credited: [source_id, ...] } }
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

    attr_reader :path

    def initialize(path = self.class.default_path)
      @path = path
      @data = load
    end

    def sources = @data["sources"]
    def downloads = @data["downloads"]
    def score(id) = sources.dig(id, "score") || 0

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
      download["checked_by"].except(*download["credited"])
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

    # Ids of the sources in the list whose id or display name equals the term.
    def find_sources(term) = sources.select { |id, s| id == term || s["name"] == term }.keys

    # Drops a source and its score from the list. Returns the removed entry,
    # or nil if there is none with this id. Downloads already confirmed stay
    # credited, so they cannot give the source its score back; only downloads
    # confirmed from now on count for it again.
    def remove(id)
      entry = sources.delete(id) or return nil
      save
      entry
    end

    private

    def now = Time.now.utc.iso8601

    def load
      data = File.exist?(path) ? YAML.safe_load_file(path) : {}
      data ||= {}
      valid = data.is_a?(Hash) && (data.keys - %w[sources downloads]).empty? && data.values.all?(Hash)
      raise TrustError, "#{path}: not a trust list written by secure-download" unless valid

      { "sources" => data.fetch("sources", {}), "downloads" => data.fetch("downloads", {}) }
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
