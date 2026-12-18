#!/usr/bin/env ruby
# frozen_string_literal: true

# Your personal web of trust for the verification scripts in this directory.
#
# prysm_verify.rb, ubuntu_verify.rb, bitcoin_verify.rb, electrum_verify.rb,
# sparrow_verify.rb, trezor_verify.rb and bitbox_verify.rb
# record every download they verify,
# together with the sources that checked it (fingerprint pages, key sources,
# signature and checksum sources). After you have tried a download and found
# that it works, confirm it here: each source that checked it gains one point.
#
#   ruby trust.rb                    # sources and their scores
#   ruby trust.rb pending            # verified downloads not confirmed yet
#   ruby trust.rb confirm FILE...    # "I tried this download and it works"
#   ruby trust.rb remove SOURCE...   # drop a source and its score from the list
#   ruby trust.rb add-key KEY_FILE [NAME]      # a PGP key of someone you know personally
#   ruby trust.rb add-key FINGERPRINT NAME
#   ruby trust.rb remove-key FINGERPRINT|NAME
#
# The download is recognised by its SHA-256, so it may have been moved or
# renamed since it was verified, but it must be unchanged. A download credits
# each source only once, however often it is verified or confirmed.
#
# The list shows two numbers per source. "score" is how many of your
# confirmed downloads the source checked. "web" (0-100, relative to the top
# source) is how central it is in your web of trust: sources are linked when
# they checked the same confirmed download, and a source ranks high when it
# has agreed often with many sources that rank high themselves.
#
# remove takes a source's name as shown in the list, or the id printed below
# the name when several sources share that name. A removed source starts
# again from zero: downloads confirmed earlier do not count for it any more.
#
# add-key marks a PGP key as belonging to someone you know personally. Give
# a file with the public key (NAME defaults to the key's first user id) or
# the 40-digit fingerprint and a name. The fingerprint may contain white
# space and need not be quoted. Only add a key you got from, or whose
# fingerprint you checked with, that person. Such keys are listed with the
# label "known personally"; the label also appears next to a builder or
# signer with that key in `--sources` and after a verification their
# signature counted in. Like scores, it never changes what a check requires.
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
  list_sources(store)
  list_keys(store)
end

def list_keys(store)
  return if store.keys.empty?

  puts "\nKeys known personally:"
  store.keys.sort_by { |fpr, k| [k["name"], fpr] }.each do |fpr, k|
    cleared = store.sources["openpgp:#{fpr}"]
    puts "  #{k["name"]}  [known personally]  added #{k["added_at"].to_s[0, 10]}" \
         "#{cleared ? ", cleared #{cleared["score"]}x as #{cleared["name"]}" : ""}"
    puts "      #{fpr}"
    k["user_ids"].each { |uid| puts "      #{uid}" unless uid == k["name"] }
  end
end

def list_sources(store)
  if store.sources.empty?
    puts "No sources cleared yet. Verify a download, try it, then run: ruby #{$PROGRAM_NAME} confirm FILE"
    return
  end

  web = store.web_scores
  puts format("%5s  %3s  %-13s  %-10s  %s", "score", "web", "role", "last", "source")
  store.sources.sort_by { |id, s| [-s["score"], -web[id], s["name"], id] }.each do |id, s|
    puts format("%5d  %3d  %-13s  %-10s  %s", s["score"], web[id], s["role"], s["last_cleared"].to_s[0, 10],
                "#{s["name"]}#{(who = store.known_personally(id)) ? "  [known personally: #{who}]" : ""}")
    puts format("%39s%s", "", id) unless id == s["name"]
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

def remove(store, term)
  ids = store.find_sources(term)
  raise TrustError, "#{term}: no such source in the trust list" if ids.empty?
  if ids.size > 1
    raise TrustError, "#{term}: #{ids.size} sources have this name; remove by id instead:\n" +
                      ids.map { |id| "  #{id}  (#{store.sources[id]["role"]})" }.join("\n")
  end

  entry = store.remove(ids.first)
  log "removed #{entry["name"]} (#{entry["role"]}, score #{entry["score"]})\n  #{ids.first}"
  true
rescue TrustError => e
  failed_line e.message
  false
end

# Takes a fingerprint off the front of the arguments, however it was typed:
# quoted or not, in groups separated by any kind of white space (also the
# non-breaking spaces of a copy from a web page), with or without 0x.
# Returns [fingerprint or nil, remaining arguments].
def take_fingerprint(args)
  (1..args.size).each do |n|
    hex = args.first(n).join.gsub(/\p{Space}/, "").sub(/\A0x/i, "")
    return [hex.upcase, args.drop(n)] if hex.match?(/\A\h{40}\z/)
    break unless hex.match?(/\A\h*\z/)
  end
  [nil, args]
end

def add_key(store, args)
  fingerprint, rest = File.exist?(args.first) ? [nil, args] : take_fingerprint(args)
  if fingerprint
    name = rest.join(" ") unless rest.empty?
    raise TrustError, "give a name for the key's owner: add-key FINGERPRINT NAME" unless name

    found = [{ fingerprint: fingerprint, user_ids: [] }]
  else
    arg = args.first
    name = args.drop(1).join(" ") if args.size > 1
    raise TrustError, "#{arg}: not a readable file, and not a 40-digit fingerprint" unless File.file?(arg)

    require_gpg!
    found = read_public_keys(arg)
    raise TrustError, "#{arg}: no PGP public key found" if found.empty?
    raise TrustError, "#{arg}: holds #{found.size} keys; a NAME can only be given for one" if name && found.size > 1
  end

  found.each do |key|
    raise TrustError, "key #{key[:fingerprint]} is REVOKED; not added" if key[:validity] == "r"

    warn_line "key #{key[:fingerprint]} has expired" if key[:validity] == "e"
    label = (name && printable(name)) || key[:user_ids].first or raise TrustError, "key #{key[:fingerprint]} has no user id; give a NAME"
    store.add_key(key[:fingerprint], name: label, user_ids: key[:user_ids])
    ok "#{label}  [known personally]\n      #{key[:fingerprint]}"
  end
  log "Only keep a key here if you got it from, or checked its fingerprint with, the person."
  true
rescue TrustError => e
  failed_line e.message
  false
end

def remove_key(store, term)
  fprs = store.find_keys(term)
  raise TrustError, "#{term}: no such key in the trust list" if fprs.empty?
  raise TrustError, "#{term}: #{fprs.size} keys have this name; remove by fingerprint:\n  #{fprs.join("\n  ")}" if fprs.size > 1

  entry = store.remove_key(fprs.first)
  log "removed key of #{entry["name"]}\n  #{fprs.first}"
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
  when "remove"
    abort "Usage: #{$PROGRAM_NAME} remove SOURCE..." if ARGV.size < 2
    exit(ARGV.drop(1).map { |t| remove(store, t) }.all? ? 0 : 1)
  when "add-key"
    abort "Usage: #{$PROGRAM_NAME} add-key KEY_FILE [NAME] | add-key FINGERPRINT NAME" if ARGV.size < 2
    exit(add_key(store, ARGV.drop(1)) ? 0 : 1)
  when "remove-key"
    abort "Usage: #{$PROGRAM_NAME} remove-key FINGERPRINT|NAME..." if ARGV.size < 2
    fingerprint, rest = take_fingerprint(ARGV.drop(1))
    exit(([fingerprint].compact + rest).map { |t| remove_key(store, t) }.all? ? 0 : 1)
  else
    abort "Usage: #{$PROGRAM_NAME} [list | pending | confirm FILE... | remove SOURCE... | " \
          "add-key KEY_FILE [NAME] | remove-key KEY...]"
  end
rescue TrustError => e
  failed_line e.message
  exit 1
end
