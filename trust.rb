#!/usr/bin/env ruby
# frozen_string_literal: true

# Your personal web of trust for the verification scripts in this directory.
#
# prysm_verify.rb and ubuntu_verify.rb record every download they verify,
# together with the sources that checked it (fingerprint pages, key sources,
# signature and checksum sources). After you have tried a download and found
# that it works, confirm it here: each source that checked it gains one point.
#
#   ruby trust.rb                    # sources and their scores
#   ruby trust.rb pending            # verified downloads not confirmed yet
#   ruby trust.rb confirm FILE...    # "I tried this download and it works"
#
# The download is recognised by its SHA-256, so it may have been moved or
# renamed since it was verified, but it must be unchanged. A download credits
# each source only once, however often it is verified or confirmed.
#
# Scores are a personal record. They are shown by `--sources` but never make
# a verification less strict.
#
# The list is kept in $SECURE_DOWNLOAD_TRUST, else
# $XDG_DATA_HOME/secure-download/trust.yml (~/.local/share/secure-download/trust.yml).

require_relative "lib/secure_download"

include SecureDownload

def list(store)
  puts "Trust list: #{store.path}"
  if store.sources.empty?
    puts "No sources cleared yet. Verify a download, try it, then run: ruby #{$PROGRAM_NAME} confirm FILE"
    return
  end

  puts format("%5s  %-13s  %-10s  %s", "score", "role", "last", "source")
  store.sources.sort_by { |id, s| [-s["score"], s["name"], id] }.each do |id, s|
    puts format("%5d  %-13s  %-10s  %s", s["score"], s["role"], s["last_cleared"].to_s[0, 10], s["name"])
    puts format("%34s%s", "", id) unless id == s["name"]
  end
end

def pending(store)
  waiting = store.downloads.select { |sha256, _| store.uncredited(sha256).any? }
  if waiting.empty?
    puts "No verified downloads are waiting to be confirmed."
    return
  end

  waiting.each do |sha256, d|
    puts "#{d["name"]}  (#{d["tool"]}, verified #{d["verified_at"].to_s[0, 10]})"
    puts "  #{d["path"]}\n  sha256 #{sha256}\n  #{store.uncredited(sha256).size} source(s) to credit"
  end
end

def confirm(store, file)
  raise TrustError, "#{file}: not a readable file" unless File.file?(file) && File.readable?(file)

  sha256 = sha256_file(file)
  credited = store.confirm(sha256) or
    raise TrustError, "#{file}: no verified download has this content (sha256 #{sha256}); " \
                      "verify it first, and note that a file changed since verification is not recognised"
  download = store.downloads[sha256]
  if credited.empty?
    log "#{file}: #{download["name"]} was already confirmed; no scores changed"
  else
    log "#{file}: confirmed #{download["name"]}, credited #{credited.size} source(s)"
    credited.each_value { |s| ok "#{s["name"]} (#{s["role"]}): score #{s["score"]}" }
  end
  true
rescue TrustError => e
  failed_line e.message
  false
end

begin
  store = TrustStore.new
  case ARGV.first
  when nil, "list" then list(store)
  when "pending" then pending(store)
  when "confirm"
    abort "Usage: #{$PROGRAM_NAME} confirm FILE..." if ARGV.size < 2
    exit(ARGV.drop(1).map { |f| confirm(store, f) }.all? ? 0 : 1)
  else
    abort "Usage: #{$PROGRAM_NAME} [list | pending | confirm FILE...]"
  end
rescue TrustError => e
  failed_line e.message
  exit 1
end
