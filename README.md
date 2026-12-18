# secure-download

Scripts that verify downloaded software against several independent sources,
so that a single compromised or tampered source cannot make a bad file pass.

| Script | What it does |
|---|---|
| [`prysm_verify.rb`](#prysm_verifyrb) | Downloads [Prysm](https://github.com/OffchainLabs/prysm) release binaries and verifies them before installing. |
| [`ubuntu_verify.rb`](#ubuntu_verifyrb) | Verifies an Ubuntu Server or Desktop ISO you have already downloaded. Downloads nothing but keys and checksum lists. |
| [`bitcoin_verify.rb`](#bitcoin_verifyrb) | Downloads and/or verifies [Bitcoin Core](https://bitcoincore.org/) release files. |
| [`electrum_verify.rb`](#electrum_verifyrb) | Downloads and/or verifies [Electrum](https://electrum.org/#download) release files. |
| [`sparrow_verify.rb`](#sparrow_verifyrb) | Downloads and/or verifies [Sparrow Wallet](https://sparrowwallet.com/download/) release files. |
| [`trezor_verify.rb`](#trezor_verifyrb) | Downloads and/or verifies [Trezor Suite](https://trezor.io/trezor-suite) desktop app files. |
| [`bitbox_verify.rb`](#bitbox_verifyrb) | Downloads and/or verifies [BitBoxApp](https://bitbox.swiss/app/) release files. |

All are built on `lib/secure_download.rb`, which holds everything they have
in common: the config file handling, HTTPS-only fetching, the isolated GnuPG
keyrings, the public key check and the signature and SHA-256 helpers. Keep
the scripts next to the `lib` directory.

After a download has been verified and you have tried it out, `trust.rb`
lets you credit the sources that checked it; see
[Web of trust](#web-of-trust).

Requirements for all: Ruby 3.x or later (standard library only, no gems)
and `gpg` (GnuPG 2.x) on your `PATH`.

# prysm_verify.rb

Downloads [Prysm](https://github.com/OffchainLabs/prysm) release binaries and
verifies each one against several independent sources before installing it.
A binary is only moved into the output directory and made executable after
every check passes. If any check fails, the download is deleted and the script
exits with a non-zero status.

## Quick start

```sh
# List the binaries in the release
ruby prysm_verify.rb --list

# Download and verify one or more binaries into the current directory
ruby prysm_verify.rb beacon-chain-v7.3.1-darwin-arm64 validator-v7.3.1-darwin-arm64

# Different release tag and output directory
ruby prysm_verify.rb --tag v7.3.1 --dir ~/bin prysmctl-v7.3.1-linux-amd64
```

Asset names must match the release exactly; use `--list` to see them.

## Options

| Option | Description |
|---|---|
| `-t`, `--tag TAG` | Release tag to download from (default `v7.3.1`). |
| `-d`, `--dir DIR` | Where to put verified binaries (default: current directory). |
| `-l`, `--list` | List the binaries in the release and exit. |
| `-c`, `--config PATH` | Use this config file (it must exist). |
| `--no-config` | Ignore any config file; use built-in sources only. |
| `--sources` | Print every source and threshold in effect, then exit. |

Environment variables:

| Variable | Description |
|---|---|
| `GITHUB_TOKEN` | Optional. Sent to the GitHub API to avoid rate limits. |
| `PRYSM_VERIFY_CONFIG` | Path to a config file (it must exist). |
| `XDG_CONFIG_HOME` | Changes the default config location (see below). |

Exit status is `0` only if every requested binary was verified.

## How it works

The script runs four checks. Each one uses several sources, so a single
compromised or tampered source cannot make a bad binary pass.

### 1. Signing key fingerprint

Prysm releases are signed with the OpenPGP key
`0AE0051D647BA3C1A917AF4072E33E4DF1A5036E`, which belongs to Prysm maintainer
Preston Van Loon. This fingerprint is built into the script, and the script
also requires that it matches the `PRYLABS_SIGNING_KEY` value in `prysm.sh` at
the same release tag on GitHub. If either one changes, the run stops.

### 2. Public key

The public key is fetched from every key source and imported into a separate,
temporary GnuPG keyring for each source. Your own `~/.gnupg` is never touched.
A source counts only if it actually serves the key with the expected
fingerprint. A source that serves an expired copy of the key is skipped with
a warning (keyservers can lag behind an extended expiry date); a copy that
shows the key as revoked stops the run.

Built-in key sources:

| Source | Operator |
|---|---|
| `prysmaticlabs.com/releases/pgp_keys.asc` | prysm |
| `github.com/prestonvanloon.gpg` | github |
| `keybase.io/prestonvanloon/pgp_keys.asc` | keybase |
| `keyserver.ubuntu.com` | hkp-pool |
| `pgpkeys.eu` | hkp-pool |
| `pgp.surf.nl` | hkp-pool |
| `keys.openpgp.org` | openpgp.org |

The public keyservers copy keys from each other, so they are grouped under one
operator (`hkp-pool`). By default, at least **4 sources** from at least
**3 different operators** must serve the key.

keys.openpgp.org currently doesn't carry this key, so it is skipped with a
warning. It is kept in the list in case it starts carrying the key.

### 3. Signature

Detached signatures (`.sig`) are downloaded from the GitHub release and from
the `prysmaticlabs.com/releases` mirror. **Every** signature must verify under
**every** key copy from step 2. A check passes only if GnuPG reports a good
signature made by the expected key. At least 2 signature sources must be
available.

### 4. SHA-256

The script computes the binary's SHA-256 hash and compares it with every
published hash:

- the `.sha256` file on the GitHub release
- the `.sha256` file on the `prysmaticlabs.com` mirror
- the `digest` GitHub reports for the asset in its API

All of them must match, and at least 2 must be available.

### Example output

```
[1] Signing key fingerprint
  ✓ pinned fingerprint matches prysm.sh@v7.3.1: 0AE0051D647BA3C1A917AF4072E33E4DF1A5036E
[2] Public key sources
  ✓ prysmaticlabs.com: serves key 0AE0051D647BA3C1A917AF4072E33E4DF1A5036E
  ...
  ! keys.openpgp.org: unavailable (HTTP 404 ...)
  ✓ 6 sources from 4 independent operators agree (prysm, github, keybase, hkp-pool)

=== client-stats-v7.3.1-darwin-arm64 ===
[3] Signatures
  ✓ sig from github valid under key from prysmaticlabs.com
  ...
[4] SHA-256
  ✓ matches github .sha256
  ✓ matches prysmaticlabs.com .sha256
  ✓ matches github API digest
VERIFIED ./client-stats-v7.3.1-darwin-arm64
  Checked by 12 sources. Once you have tried it and it works, credit them with:
    ruby /path/to/trust.rb confirm /path/to/client-stats-v7.3.1-darwin-arm64
```

## Configuration

The built-in sources are always used. An optional YAML file can **add**
sources and **raise** thresholds. It cannot remove built-in sources or lower
any threshold, so a config file can only make verification stricter or broader.

The config file is looked up in this order:

1. `--config PATH`
2. `$PRYSM_VERIFY_CONFIG`
3. `$XDG_CONFIG_HOME/prysm-verify/config.yml` (normally
   `~/.config/prysm-verify/config.yml`)

A missing default file is fine. A file named with `--config` or
`$PRYSM_VERIFY_CONFIG` must exist. Start from the example:

```sh
mkdir -p ~/.config/prysm-verify
cp prysm_verify.example.yml ~/.config/prysm-verify/config.yml
chmod 600 ~/.config/prysm-verify/config.yml
ruby prysm_verify.rb --sources   # check what is in effect
```

### File format

```yaml
key_sources:
  - name: my-offline-copy
    operator: me
    file: ~/keys/prysm.asc
    required: true

signature_sources:
  - name: my-mirror
    url: https://mirror.example.org/prysm/{tag}/{asset}.sig

sha256_sources:
  - name: my-mirror .sha256
    url: https://mirror.example.org/prysm/{tag}/{asset}.sha256

thresholds:
  min_key_source_operators: 4
```

Each source has:

| Field | Description |
|---|---|
| `name` | Required and unique, including against built-in names. |
| `url` / `file` / `github_asset` | Exactly one. `url` must be `https://`. `file` is a local path (`~` is expanded). `github_asset` is an asset name on the GitHub release. |
| `operator` | Key sources only, and required for them. Sources with the same operator count once towards `min_key_source_operators`, so label them honestly. |
| `required` | Optional. If `true`, the run fails when the source is unavailable. Otherwise an unavailable source is skipped with a warning. |

Placeholders allowed in `url`, `file` and `github_asset`: `{asset}` (binary
name), `{tag}` (release tag), `{fingerprint}` (signing key fingerprint).

Thresholds and their built-in minimums:

| Threshold | Minimum |
|---|---|
| `min_key_sources` | 4 |
| `min_key_source_operators` | 3 |
| `min_signature_sources` | 2 |
| `min_sha256_sources` | 2 |

A SHA-256 source's content must start with a 64-character hex digest (the
usual `<hash>  <filename>` format works).

The config file is checked strictly. Unknown sections or fields, duplicate
names, non-HTTPS URLs and lowered thresholds all stop the run with a
`CONFIG ERROR`. The script warns if the file is writable by group or others.

## Limitations

- **Shared control:** GitHub and prysmaticlabs.com are both under the Prysm
  team's control. They protect against a hacked host or a tampered download,
  not against the publisher itself being compromised. The maintainer's GitHub
  and Keybase accounts, the keyservers, and any sources you add are what make
  the key check independent of the project's own infrastructure.
- **Key rotation:** if Prysm switches to a new signing key, the script refuses
  to verify until `PINNED_FINGERPRINT` in `prysm_verify.rb` is updated. Confirm
  a new fingerprint through channels outside this script before changing it.
- **Overwrites:** a binary that passes verification replaces any existing file
  of the same name in the output directory.
- **Windows binaries:** `.exe` files are verified but not given an executable
  bit.

# ubuntu_verify.rb

Verifies an Ubuntu Server or Ubuntu Desktop ISO that is already on disk. The
ISO is only read: it is never downloaded, changed, moved or deleted, whatever
the result.

## Quick start

```sh
# Verify one or more ISOs; the release is taken from the file name
ruby ubuntu_verify.rb ~/Downloads/ubuntu-24.04.3-live-server-amd64.iso
ruby ubuntu_verify.rb ubuntu-24.04.3-desktop-amd64.iso ubuntu-26.04-live-server-amd64.iso

# The file was renamed: say which official image it should be
ruby ubuntu_verify.rb --name ubuntu-24.04.3-desktop-amd64.iso ~/Downloads/installer.iso
```

## Options

| Option | Description |
|---|---|
| `-r`, `--release VERSION` | Ubuntu release, e.g. `24.04.3` (default: taken from the file name). |
| `-n`, `--name NAME` | Official file name to check against, if the ISO was renamed. Single file only. |
| `-c`, `--config PATH` | Use this config file (it must exist). |
| `--no-config` | Ignore any config file; use built-in sources only. |
| `--sources` | Print every source and threshold in effect, then exit. |

`UBUNTU_VERIFY_CONFIG` and `XDG_CONFIG_HOME` work as for `prysm_verify.rb`.
Exit status is `0` only if every file was verified.

## How it works

Ubuntu does not sign the ISO itself. Each release directory has a
`SHA256SUMS` file listing the hash of every image, and `SHA256SUMS.gpg`, a
signature over that list. So the chain is: pinned key → signed list → hash of
your ISO.

### 1. Signing key fingerprint

Lists are signed with the "Ubuntu CD Image Automatic Signing Key (2012)",
`843938DF228D22F7B3742BC0D94AA3F0EFE21092`. This fingerprint is built into
the script, and it must also be published on at least one of Ubuntu's own
pages: the [verification tutorial](https://ubuntu.com/tutorials/how-to-verify-ubuntu)
or the [Security Team FAQ](https://wiki.ubuntu.com/SecurityTeam/FAQ).

### 2. Public key

Same check as for Prysm: the key is fetched from every key source into its
own temporary keyring, and a source counts only if it serves the key with the
pinned fingerprint.

| Source | Operator |
|---|---|
| `keyserver.ubuntu.com` | hkp-pool |
| `pgpkeys.eu` | hkp-pool |
| `pgp.surf.nl` | hkp-pool |
| `sources.debian.org` (Debian's `ubuntu-keyring` package) | debian |
| `/usr/share/keyrings/ubuntu-archive-keyring.gpg` (only on Ubuntu) | local |
| `keys.openpgp.org` | openpgp.org |

By default at least **3 sources** from at least **2 different operators**
must serve the key. On a machine that is not running Ubuntu the local keyring
is skipped with a warning. keys.openpgp.org currently serves this key without
a user ID, which GnuPG cannot import, so it is skipped with a warning too.

### 3. Signed checksum lists

`SHA256SUMS` and `SHA256SUMS.gpg` are fetched from `releases.ubuntu.com`,
`cdimage.ubuntu.com`, `old-releases.ubuntu.com` and the mirrors
`mirrors.kernel.org`, `ftp.halifax.rwth-aachen.de` and
`mirror.csclub.uwaterloo.ca`. **Every** list that can be fetched must be
validly signed by the pinned key under **every** key copy from step 2; one
list with a bad signature fails the run. A source that does not have the
release is skipped with a warning.

### 4. SHA-256

The script hashes the ISO and compares the result with the entry for its file
name in every verified list. All of them must match, and at least **2** lists
must contain the file. (Not every server lists every image: amd64 images are
on `releases.ubuntu.com` and its mirrors, other architectures on
`cdimage.ubuntu.com`.)

## Configuration

Same rules and file format as for `prysm_verify.rb` (see above): sources can
only be added, thresholds only raised. Differences:

- Default location `~/.config/ubuntu-verify/config.yml`, environment variable
  `UBUNTU_VERIFY_CONFIG`, example file `ubuntu_verify.example.yml`.
- Sections are `key_sources` and `checksum_sources`. A checksum source points
  at a `SHA256SUMS` file; the signature is fetched from the same location
  with `.gpg` appended.
- Locators are `url` and `file` only. Placeholders: `{release}` (`24.04.3`),
  `{series}` (`24.04`), `{fingerprint}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2),
  `min_checksum_sources` (2).

## Limitations

- **One signing key:** every list is signed by the same Canonical key, so the
  mirrors protect against a tampered or stale server, not against that key
  being compromised.
- **File name matters:** a hash is looked up by file name. An ISO that passes
  is the official image of that name; use `--name` for renamed files.
- **Official images only:** the built-in sources cover Ubuntu Server and
  Desktop (and whatever else shares their release directories). Flavours such
  as Kubuntu are published elsewhere and are not covered.
- **Key rotation:** if Ubuntu changes its signing key, update
  `PINNED_FINGERPRINT` in `ubuntu_verify.rb` after confirming the new
  fingerprint through channels outside this script.

# bitcoin_verify.rb

Downloads Bitcoin Core release files, verifies them, or both.

## Quick start

```sh
# List the files of the latest release (or of --release 32.1)
ruby bitcoin_verify.rb --list

# Download and verify; the file only lands in the output directory if it passes
ruby bitcoin_verify.rb --dir ~/Downloads bitcoin-32.1-x86_64-linux-gnu.tar.gz

# Download only: nothing is checked
ruby bitcoin_verify.rb --download-only bitcoin-32.1-arm64-apple-darwin.zip

# Verify only: a file already on disk, which is never changed or deleted
ruby bitcoin_verify.rb --verify-only ~/Downloads/bitcoin-32.1-x86_64-linux-gnu.tar.gz
```

The release is taken from the file name (`bitcoin-32.1-…` → `32.1`).

## Options

| Option | Description |
|---|---|
| `--download-only` | Download without verifying. The file is reported as `DOWNLOADED, NOT VERIFIED`. Does not need `gpg`. |
| `--verify-only` | Verify existing files. Nothing is downloaded except keys and checksum lists. |
| `-r`, `--release VERSION` | Bitcoin Core release, e.g. `32.1` (default: taken from the file name; for `--list`, the latest). |
| `-d`, `--dir DIR` | Where to put downloads (default: current directory). |
| `-f`, `--from SOURCE` | Download only from the download source with this name. |
| `-n`, `--name NAME` | With `--verify-only`: the official file name, if the file was renamed. Single file only. |
| `-l`, `--list` | List the files of a release and exit. The list is not verified. |
| `-c`, `--config PATH` | Use this config file (it must exist). |
| `--no-config` | Ignore any config file; use built-in sources only. |
| `--sources` | Print every source, builder and threshold in effect, then exit. |

`BITCOIN_VERIFY_CONFIG` and `XDG_CONFIG_HOME` work as for `prysm_verify.rb`;
`GITHUB_TOKEN` is used for the one GitHub API call made by `--list`.
Exit status is `0` only if every file succeeded.

## Download sources

Two download sources are built in:

| Name | Where | Files come from |
|---|---|---|
| `bitcoincore.org` | <https://bitcoincore.org/en/download/> | `https://bitcoincore.org/bin/bitcoin-core-{release}/` |
| `github.com/bitcoin/bitcoin` | <https://github.com/bitcoin/bitcoin/releases/> | `https://github.com/bitcoin/bitcoin/releases/download/v{release}/` |

A file is downloaded from the first source that has it, or only from the one
named with `--from`. Both are asked for the checksum list.

**The GitHub releases of `bitcoin/bitcoin` currently carry no files** (checked
for 32.1: the release exists but has no assets). Until that changes, this
source is skipped with a warning, every download comes from bitcoincore.org,
and `--from github.com/bitcoin/bitcoin` fails. The second checksum list comes
from the guix.sigs attestations instead (see below). GitHub is still used to
cross-check the latest release number for `--list`.

## How it works

Bitcoin Core has no single signing key. Each release directory has
`SHA256SUMS`, listing the hash of every file, and `SHA256SUMS.asc`, which
holds one signature over that list for each builder who reproduced the build
independently. The script trusts eight builders, pinned by fingerprint in
`BUILDERS` (`--sources` prints them). They are the builders who signed 32.1.

### 1. Builder keys

Each pinned builder's key is fetched from every key source into its own
temporary keyring:

| Source | Operator |
|---|---|
| [`bitcoin-core/guix.sigs`](https://github.com/bitcoin-core/guix.sigs/tree/main/builder-keys) on GitHub (required) | github |
| `keys.openpgp.org` | openpgp.org |
| `keyserver.ubuntu.com` | hkp-pool |
| `pgpkeys.eu` | hkp-pool |
| `pgp.surf.nl` | hkp-pool |

A builder is used only if the project's `guix.sigs` repository serves the
pinned key, and at least **3 sources** from **2 operators** in total serve it.
Expired copies do not count, and some keyservers do serve outdated copies of
these keys, so expect warnings here and one or two builders reported as
`not used`. At least **3 builders** must remain usable.

### 2. Signed checksum lists

`SHA256SUMS` and `SHA256SUMS.asc` are fetched from every download source.
Every list that can be fetched must carry good signatures from at least
**3** usable builders. A builder's signature counts only if it is good under
at least 3 copies of that builder's key from 2 operators; a wrong signature
under any copy fails the run. Signatures by people who are not pinned are
ignored.

A second, independent checksum list comes from the **guix.sigs
attestations**: in the project's
[`guix.sigs`](https://github.com/bitcoin-core/guix.sigs) repository every
builder commits their own checksum list for a release, signed by themselves.
The script fetches the list of each usable builder and checks its signature
the same way. At least **3** builders must have a validly signed list, and
if two builders give different hashes for the same file the run fails. A
file counts as listed when at least 3 builders attest to it.

### 3. SHA-256

The file's hash must equal its entry in every verified list, and at least
**2** lists must contain it: normally the one from bitcoincore.org and the
guix.sigs attestations.

## Configuration

Same rules and file format as for `prysm_verify.rb`: sources can only be
added, thresholds only raised. Differences:

- Default location `~/.config/bitcoin-verify/config.yml`, environment
  variable `BITCOIN_VERIFY_CONFIG`, example file `bitcoin_verify.example.yml`.
- Sections are `key_sources`, `download_sources` and `attestation_sources`.
  Locators are `url` and `file` only.
- A key source locates one builder's key; placeholders `{builder}` and
  `{fingerprint}`. A download source locates any file of a release, including
  `SHA256SUMS` and `SHA256SUMS.asc`; placeholders `{release}` and `{file}`.
  An attestation source locates one builder's own checksum list, with the
  signature at the same location plus `.asc`; placeholders `{release}` and
  `{builder}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2),
  `min_builder_signatures` (3), `min_checksum_sources` (2).
- The list of builders is not configurable; edit `BUILDERS` in the script.

## Limitations

- **One real download source:** as long as GitHub carries no files, the file
  itself comes from bitcoincore.org alone. Its hash is checked against two
  independently hosted lists (bitcoincore.org and guix.sigs on GitHub), but
  both rest on the same pinned builders' signatures.
- **Both lists are needed:** if the guix.sigs repository is unreachable, or
  fewer than 3 pinned builders have attested there, verification fails.
- **Pinned builders:** the fingerprints in `BUILDERS` were taken from the
  `guix.sigs` repository and matched the signatures on release 32.1. Confirm
  them through channels outside this script if you can. When builders change
  or rotate keys, update `BUILDERS`; with fewer than 3 usable builders the
  script refuses to verify.
- **Download only:** `--download-only` checks nothing. Run `--verify-only`
  on the file before using it.
- **Release candidates** are published in a different directory and are not
  supported.
- **Overwrites:** a downloaded file replaces any existing file of the same
  name in the output directory.

# electrum_verify.rb

Downloads and/or verifies release files of the
[Electrum](https://electrum.org/#download) Bitcoin wallet. It works like
`bitcoin_verify.rb`, with the same three modes.

## Quick start

```sh
# List the files of the latest release (or of --release 4.8.4)
ruby electrum_verify.rb --list

# Download and verify; the file only lands in the output directory if it passes
ruby electrum_verify.rb --dir ~/Downloads electrum-4.8.4.dmg

# Download only: nothing is checked
ruby electrum_verify.rb --download-only Electrum-4.8.4.tar.gz

# Verify only: a file already on disk, which is never changed or deleted
ruby electrum_verify.rb --verify-only ~/Downloads/electrum-4.8.4-x86_64.AppImage
```

The release is taken from the file name (`electrum-4.8.4-…` → `4.8.4`).

## Options

The options are those of [`bitcoin_verify.rb`](#options-2): `--download-only`,
`--verify-only`, `-r`/`--release`, `-d`/`--dir`, `-f`/`--from`, `-n`/`--name`,
`-l`/`--list`, `-c`/`--config`, `--no-config` and `--sources`. The config
environment variable is `ELECTRUM_VERIFY_CONFIG`. Exit status is `0` only if
every file succeeded.

## Download source

One download source is built in: `download.electrum.org`, the server behind
<https://electrum.org/#download>
(`https://download.electrum.org/{release}/{file}`). The project warns against
downloading Electrum from anywhere else, and its GitHub repository has no
releases with files. More can be added in the config file.

## How it works

Electrum publishes **no checksum lists**. Its builds are reproducible, and
each release file is signed directly by the people who built it. So this
script checks signatures over the file itself and has no separate hash step.

The signers it trusts are pinned by fingerprint in `SIGNERS` at the top of
the script:

| Signer | Fingerprint | |
|---|---|---|
| `ThomasV` | `6694D8DE7BE8EE5631BED9502BD5824B7F9470E6` | required |
| `sombernight_releasekey` | `0EEDCFD5CAFB459067349B23CA9EEEC43DF911DC` | required |
| `Emzy` | `9EDAFF80E080659604F4A76B2EBB056FD847F8A7` | |
| `felixb_f321x` | `AA0BC6824B397BBA99776E157ED8D82B37192688` | |

### 1. Signer keys

Each signer's key is fetched from every key source: the
[`pubkeys`](https://github.com/spesmilo/electrum/tree/master/pubkeys)
directory of the Electrum repository on GitHub (required), keys.openpgp.org,
keyserver.ubuntu.com, pgpkeys.eu and pgp.surf.nl. As in `bitcoin_verify.rb`,
a signer is usable only if at least **3** sources from **2** operators serve
the pinned key; expired copies do not count. Both required signers must be
usable.

### 2. Signatures

For every file, `download.electrum.org` has `FILE.asc` with the signatures of
all signers. Some signers also commit theirs to the project's
[`electrum-signatures`](https://github.com/spesmilo/electrum-signatures)
repository on GitHub. The script fetches both.

- A signature counts only if it is good under at least 3 copies of the
  signer's key from 2 operators.
- A wrong signature of a pinned signer, from any source, fails the run.
- The file must be signed by **both required signers**. This is the
  project's own rule: its server only publishes a file once ThomasV and
  SomberNight have signed it.
- At least **2** signers in total must have signed.

There is no minimum number of signature sources. A valid signature proves
the same thing wherever it is hosted; a second source can only add signers
or expose a wrong signature.

The SHA-256 of a verified file is printed and recorded for the
[web of trust](#web-of-trust).

## Configuration

Same rules as for [`prysm_verify.rb`](#configuration): sources can only be
added, thresholds only raised. Differences:

- Default location `~/.config/electrum-verify/config.yml`, environment
  variable `ELECTRUM_VERIFY_CONFIG`, example file
  `electrum_verify.example.yml`.
- Sections are `key_sources`, `download_sources` and `signature_sources`.
  Locators are `url` and `file` only.
- A key source locates one signer's key; placeholders `{signer}` and
  `{fingerprint}`. A download source locates any file of a release, with the
  signatures at the same location plus `.asc`; placeholders `{release}` and
  `{file}`. A signature source locates one signer's signature over a file;
  placeholders `{release}`, `{file}` and `{signer}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2),
  `min_signers` (2).
- The signers are not configurable; edit `SIGNERS` and `REQUIRED_SIGNERS` in
  the script.

## Limitations

- **Two signers in practice** (checked for 4.8.4 on 2026-12-12): only the
  signatures of ThomasV and SomberNight count. The public keyservers serve
  a copy of Emzy's key whose signing subkey has expired, and felixb_f321x's
  key is on too few key sources. Both are picked up automatically once the
  key sources catch up. The `electrum-signatures` repository currently holds
  signatures of these two signers only, so it adds nothing yet.
- **Pinned signers:** the fingerprints in `SIGNERS` were taken from the
  Electrum repository on GitHub and matched the signatures on release 4.8.4.
  Confirm them through channels outside this script if you can.
- **One download source:** the file comes from download.electrum.org alone.
  What protects you is the signatures, made with keys that are checked
  against sources the download server does not control.
- **No operating system signatures:** the Apple and Windows code signatures
  of the binaries are not checked.
- **`--download-only` verifies nothing.** Run `--verify-only` on the file
  before using it.
- **Overwrites:** a downloaded file replaces any existing file of the same
  name in the output directory.

# sparrow_verify.rb

Downloads and/or verifies release files of
[Sparrow Wallet](https://sparrowwallet.com/download/). It has the same three
modes as `bitcoin_verify.rb` and checks a single pinned key like
`ubuntu_verify.rb`.

## Quick start

```sh
# List the files of the latest release (or of --release 2.5.7)
ruby sparrow_verify.rb --list

# Download and verify; the file only lands in the output directory if it passes
ruby sparrow_verify.rb --dir ~/Downloads Sparrow-2.5.7-aarch64.dmg

# Download only: nothing is checked
ruby sparrow_verify.rb --download-only sparrowwallet-2.5.7-x86_64.tar.gz

# Verify only: a file already on disk, which is never changed or deleted
ruby sparrow_verify.rb --verify-only ~/Downloads/Sparrow-2.5.7-aarch64.dmg
```

The release is taken from the file name (`Sparrow-2.5.7-…`,
`sparrowwallet_2.5.7-1_…` → `2.5.7`).

## Options

The options are those of [`bitcoin_verify.rb`](#options-2): `--download-only`,
`--verify-only`, `-r`/`--release`, `-d`/`--dir`, `-f`/`--from`, `-n`/`--name`,
`-l`/`--list`, `-c`/`--config`, `--no-config` and `--sources`. The config
environment variable is `SPARROW_VERIFY_CONFIG`. `GITHUB_TOKEN` is used for
the GitHub API calls. Exit status is `0` only if every file succeeded.

## Download source

One download source is built in: the GitHub releases of
[`sparrowwallet/sparrow`](https://github.com/sparrowwallet/sparrow/releases),
which is where <https://sparrowwallet.com/download/> links to. More can be
added in the config file.

## How it works

Every Sparrow release carries a manifest, `sparrow-VERSION-manifest.txt`,
with the SHA-256 of each file, and a signature over it made with the
developer's key. That key is pinned in the script:
`D4D0D3202FC06849A257B38DE94618334C674B40` (Craig Raw).

### 1. Signing key fingerprint

At least one of the project's own pages must state the pinned fingerprint:
the download page on sparrowwallet.com or the README of the repository on
GitHub.

### 2. Public key

The key is fetched from keybase.io (where the project tells users to get
it), keys.openpgp.org, keyserver.ubuntu.com, pgpkeys.eu and pgp.surf.nl. At
least **3** sources from **2** operators must serve a key with the pinned
fingerprint; expired copies do not count.

### 3. Signed manifest

The manifest and its signature are fetched from every download source. Each
fetched manifest must be validly signed under **every** copy of the key from
step 2.

### 4. SHA-256

The file's hash must equal its entry in every verified manifest, and the
SHA-256 that GitHub's API reports for the release file. At least **2** of
these checksum sources must be available: normally the signed manifest and
GitHub's digest.

## Configuration

Same rules as for [`prysm_verify.rb`](#configuration): sources can only be
added, thresholds only raised. Differences:

- Default location `~/.config/sparrow-verify/config.yml`, environment
  variable `SPARROW_VERIFY_CONFIG`, example file `sparrow_verify.example.yml`.
- Sections are `key_sources` and `download_sources`. Locators are `url` and
  `file` only.
- A key source locates the signing key; placeholder `{fingerprint}`. A
  download source locates any file of a release, including the manifest and
  its signature; placeholders `{release}` and `{file}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2),
  `min_checksum_sources` (2).

## Limitations

- **One signer:** everything rests on one developer's key. Unlike Bitcoin
  Core and Electrum, no second person signs the release.
- **GitHub twice:** the file, the manifest and the second checksum all come
  from GitHub. GitHub's digest is not signed; it only shows that GitHub's
  own record of the file agrees with the signed manifest. What protects you
  is the signature, made with a key checked against sources GitHub does not
  control.
- **GitHub API needed:** if the API is unreachable or rate-limited, the
  second checksum is missing and verification fails. Set `GITHUB_TOKEN` if
  you hit the limit.
- **Pinned key:** the fingerprint was taken from the project's download
  page and matched the signature on release 2.5.7. Confirm it through
  channels outside this script if you can. The key expires in 2027 unless
  the developer extends it.
- **No operating system signatures:** the Apple and Windows code signatures
  of the binaries are not checked.
- **`--download-only` verifies nothing.** Run `--verify-only` on the file
  before using it.
- **Overwrites:** a downloaded file replaces any existing file of the same
  name in the output directory.

# trezor_verify.rb

Downloads and/or verifies the desktop app files of
[Trezor Suite](https://trezor.io/trezor-suite). It has the same three modes
as `bitcoin_verify.rb` and checks a single pinned key like
`sparrow_verify.rb`.

## Quick start

```sh
# List the files of the latest release (or of --release 26.11.2)
ruby trezor_verify.rb --list

# Download and verify; the file only lands in the output directory if it passes
ruby trezor_verify.rb --dir ~/Downloads Trezor-Suite-26.11.2-mac-arm64.dmg

# Download only: nothing is checked
ruby trezor_verify.rb --download-only Trezor-Suite-26.11.2-linux-x86_64.AppImage

# Verify only: a file already on disk, which is never changed or deleted
ruby trezor_verify.rb --verify-only ~/Downloads/Trezor-Suite-26.11.2-mac-arm64.dmg
```

The release is taken from the file name (`Trezor-Suite-26.11.2-…` →
`26.11.2`).

## Options

The options are those of [`bitcoin_verify.rb`](#options-2): `--download-only`,
`--verify-only`, `-r`/`--release`, `-d`/`--dir`, `-f`/`--from`, `-n`/`--name`,
`-l`/`--list`, `-c`/`--config`, `--no-config` and `--sources`. The config
environment variable is `TREZOR_VERIFY_CONFIG`. `GITHUB_TOKEN` is used for
the GitHub API calls. Exit status is `0` only if every file succeeded.

## Download sources

Two download sources are built in:

| Name | Files come from |
|---|---|
| `data.trezor.io` | `https://data.trezor.io/suite/releases/desktop/v{release}/`, which <https://trezor.io/trezor-suite> downloads from |
| `github.com/trezor/trezor-suite` | `https://github.com/trezor/trezor-suite/releases/download/v{release}/` |

A file is downloaded from the first source that has it, or from the one
named with `--from`. Both are asked for the signature.

## How it works

Every Trezor Suite desktop file has a detached signature, `FILE.asc`, made
with the "SatoshiLabs 2021 Signing Key". That key is pinned in the script:
`EB483B26B078A4AA1B6F425EE21B6950A2ECB65C`. Trezor publishes no signed
checksum list.

### 1. Signing key fingerprint

Trezor's guide on verifying Trezor Suite, on trezor.io, must state the
pinned fingerprint.

### 2. Public key

The key is fetched from trezor.io, Trezor's `webwallet-data` repository on
GitHub, keys.openpgp.org, keyserver.ubuntu.com, pgpkeys.eu and pgp.surf.nl.
At least **3** sources from **2** operators must serve a key with the pinned
fingerprint; expired copies do not count.

### 3. Signatures

`FILE.asc` is fetched from every download source. At least **2** sources
must have it, and every fetched signature must be good under **every** copy
of the key from step 2.

### 4. SHA-256

The file's hash must equal the SHA-256 that GitHub's API reports for the
release file. This digest is not signed, so it is an extra check only: if
the API is unreachable or rate-limited, the step is skipped with a warning
and the file can still be verified by its signatures.

## Configuration

Same rules as for [`prysm_verify.rb`](#configuration): sources can only be
added, thresholds only raised. Differences:

- Default location `~/.config/trezor-verify/config.yml`, environment
  variable `TREZOR_VERIFY_CONFIG`, example file `trezor_verify.example.yml`.
- Sections are `key_sources` and `download_sources`. Locators are `url` and
  `file` only.
- A key source locates the signing key; placeholder `{fingerprint}`. A
  download source locates any file of a release, with the signature at the
  same location plus `.asc`; placeholders `{release}` and `{file}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2),
  `min_signature_sources` (2).

## Limitations

- **One key, one company:** everything rests on SatoshiLabs' signing key.
  Nobody outside the company signs the release.
- **One fingerprint page:** only one Trezor page stating the fingerprint is
  built in. If Trezor moves it, step 1 fails until `FINGERPRINT_ANCHORS` in
  the script is updated.
- **Same signature twice:** data.trezor.io and GitHub hold the same
  signature. Asking both shows they agree; it does not add a second signer.
- **Pinned key:** the fingerprint was taken from Trezor's guide and matched
  the signature on release 26.11.2. Confirm it through channels outside
  this script if you can. If Trezor moves to a new signing key, the script
  must be updated.
- **Desktop app only:** the mobile apps and device firmware are not covered.
- **No operating system signatures:** the Apple and Windows code signatures
  of the binaries are not checked.
- **`--download-only` verifies nothing.** Run `--verify-only` on the file
  before using it.
- **Overwrites:** a downloaded file replaces any existing file of the same
  name in the output directory.

# bitbox_verify.rb

Downloads and/or verifies release files of the
[BitBoxApp](https://bitbox.swiss/app/). It has the same three modes as
`bitcoin_verify.rb` and checks a single pinned key like `trezor_verify.rb`.

## Quick start

```sh
# List the files of the latest release (or of --release 4.53.0)
ruby bitbox_verify.rb --list

# Download and verify; the file only lands in the output directory if it passes
ruby bitbox_verify.rb --dir ~/Downloads BitBox-4.53.0-macOS.dmg

# Download only: nothing is checked
ruby bitbox_verify.rb --download-only BitBox-4.53.0-x86_64.AppImage

# Verify only: a file already on disk, which is never changed or deleted
ruby bitbox_verify.rb --verify-only ~/Downloads/BitBox-4.53.0-macOS.dmg
```

The release is taken from the file name (`BitBox-4.53.0-…`,
`bitbox_4.53.0_…` → `4.53.0`).

Some releases are updates for one platform only. `--list` then prints two
releases: the latest one on GitHub and the one the app's own update check
offers.

## Options

The options are those of [`bitcoin_verify.rb`](#options-2): `--download-only`,
`--verify-only`, `-r`/`--release`, `-d`/`--dir`, `-f`/`--from`, `-n`/`--name`,
`-l`/`--list`, `-c`/`--config`, `--no-config` and `--sources`. The config
environment variable is `BITBOX_VERIFY_CONFIG`. `GITHUB_TOKEN` is used for
the GitHub API calls. Exit status is `0` only if every file succeeded.

## Download source

One download source is built in: the GitHub releases of
[`BitBoxSwiss/bitbox-wallet-app`](https://github.com/BitBoxSwiss/bitbox-wallet-app/releases),
which is where <https://bitbox.swiss/download/> links to. More can be added
in the config file.

## How it works

Every BitBoxApp release file has a detached signature, `FILE.asc`, made with
the "ShiftCrypto Security" key. That key is pinned in the script:
`DD09E41309750EBFAE0DEF63509249B068D215AE`. BitBox publishes no signed
checksum list.

### 1. Signing key fingerprint

At least one of BitBox's own pages must state the pinned fingerprint: the
support article on verifying the BitBoxApp or the release notes on GitHub.

### 2. Public key

The key is fetched from bitbox.swiss, keys.openpgp.org,
keyserver.ubuntu.com, pgpkeys.eu and pgp.surf.nl. At least **3** sources
from **2** operators must serve a key with the pinned fingerprint; expired
copies do not count.

### 3. Signature

`FILE.asc` is fetched from every download source. At least one must have
it, and every fetched signature must be good under **every** copy of the key
from step 2.

### 4. SHA-256

The file's hash must equal the SHA-256 that GitHub's API reports for the
release file. This digest is not signed, so it is an extra check only: if
the API is unreachable or rate-limited, the step is skipped with a warning
and the file can still be verified by its signature.

## Configuration

Same rules as for [`prysm_verify.rb`](#configuration): sources can only be
added, thresholds only raised. Differences:

- Default location `~/.config/bitbox-verify/config.yml`, environment
  variable `BITBOX_VERIFY_CONFIG`, example file `bitbox_verify.example.yml`.
- Sections are `key_sources` and `download_sources`. Locators are `url` and
  `file` only.
- A key source locates the signing key; placeholder `{fingerprint}`. A
  download source locates any file of a release, with the signature at the
  same location plus `.asc`; placeholders `{release}` and `{file}`.
- Thresholds: `min_key_sources` (3), `min_key_source_operators` (2).

## Limitations

- **One key, one company:** everything rests on the company's signing key.
  Nobody outside the company signs the release.
- **No spare key source:** only three of the built-in key sources have the
  key today, and three are required. If one of bitbox.swiss,
  keys.openpgp.org or keyserver.ubuntu.com is down, verification fails
  until it is back or you add a key source in the config file.
- **GitHub twice:** the file, its signature and the SHA-256 all come from
  GitHub. What protects you is the signature, made with a key checked
  against sources GitHub does not control.
- **bitbox.swiss pages are not read:** the site turns scripts away with a
  browser check, so the download page is not used to confirm the
  fingerprint. The key file on bitbox.swiss is reachable.
- **Pinned key:** the fingerprint was taken from BitBox's release notes and
  matched the signatures on releases 4.53.0 and 4.53.1. Confirm it through
  channels outside this script if you can. If BitBox moves to a new signing
  key, the script must be updated.
- **App only:** device firmware is not covered. The Android APK on GitHub
  is signed the same way and can be checked.
- **No operating system signatures:** the Apple and Windows code signatures
  of the binaries are not checked.
- **`--download-only` verifies nothing.** Run `--verify-only` on the file
  before using it.
- **Overwrites:** a downloaded file replaces any existing file of the same
  name in the output directory.

# Web of trust

`trust.rb` keeps a personal list of the sources that have checked downloads
which then turned out to work for you. Every source has a score: the number
of your confirmed downloads it helped to check.

```sh
# 1. Verify (either script). The download and its sources are recorded.
ruby ubuntu_verify.rb ~/Downloads/ubuntu-24.04.3-live-server-amd64.iso

# 2. Try the download: install from the ISO, run the binary, ...

# 3. It works: credit every source that checked it
ruby trust.rb confirm ~/Downloads/ubuntu-24.04.3-live-server-amd64.iso

ruby trust.rb            # sources and their scores
ruby trust.rb pending    # verified downloads you have not confirmed yet

# A source lost your trust: drop it and its score
ruby trust.rb remove pgpkeys.eu

# Someone you know personally gave you their PGP key
ruby trust.rb add-key ~/keys/alice.asc "Alice (met at the meetup)"
```

How it works:

- Each successful verification records the file's SHA-256 and the sources
  that checked it: the fingerprint pages, the key sources that served the
  key, and the signature, SHA-256 or checksum-list sources that matched.
  For Bitcoin Core, the builders whose signatures counted are recorded as
  sources too.
  Sources that were skipped as unavailable are not recorded.
- `confirm` recognises a download by its SHA-256, so the file may have been
  moved or renamed, but not changed. A file that was never verified cannot be
  confirmed.
- A download credits each source once. Verifying or confirming the same file
  again does not raise scores; if a later verification of that file involved
  additional sources, confirming again credits just those.
- A source is identified by where it fetches from, not by its name. The
  keyservers used by several scripts therefore have one shared score.
- Scores are shown by `trust.rb` and next to each source in `--sources`
  (`cleared 3x`). They are a record for you only: **no check becomes less
  strict because a source has a high score.**
- `remove` takes the source's name as shown in the list. When several
  sources share a name (for example a key source and a signature source on
  the same site), it lists their ids and you remove by id instead. A removed
  source starts again from zero: downloads you confirmed earlier do not count
  for it any more, only ones you confirm from then on.
- Removing a source also takes it out of the web score below.
- If every source that checked a download still has score zero, the script
  prints a warning after `VERIFIED`. The download has passed all checks; the
  warning only tells you that none of those sources has been cleared by you
  before. Expect it on your first runs.

## Web score

Besides the plain score, `trust.rb` shows a **web** score from 0 to 100 for
each source. It measures how central the source is in your web of trust:

- Two sources are linked when both checked the same confirmed download: they
  agreed with each other about something that then worked. Every further
  such download makes the link stronger.
- Each source's standing is passed along its links in proportion to their
  strength (weighted PageRank, damping 0.85). A source ranks high when it
  has agreed often with many sources that rank high themselves.
- The most central source gets 100 and the others are scaled to it.

```
score  web  role           last        source
    2  100  key            2026-12-11  keyserver.ubuntu.com
    1   57  key            2026-12-11  prysmaticlabs.com
    1   49  checksum list  2026-12-11  releases.ubuntu.com
```

The plain score counts how often a source was cleared; the web score also
depends on who it agreed with. A keyserver used for both Prysm and Ubuntu
connects the two groups of sources and so ranks above sources that only ever
appear in one of them. The web score is recomputed from the recorded
downloads each time, is also shown by `--sources` (`cleared 2x, web 100`),
and like the plain score never changes how strict a check is.

## Keys of people you know personally

You can add the PGP key of someone you know personally to the list by hand.
It is always shown with the label **known personally**.

```sh
# From a file with the public key; the name defaults to the key's first user id
ruby trust.rb add-key ~/keys/alice.asc
ruby trust.rb add-key ~/keys/alice.asc "Alice (met at the meetup)"

# From a fingerprint you checked with the person; a name is required
ruby trust.rb add-key "E777 299F C265 DD04 7930 70EB 944D 35F9 AC3D B76A" "Alice"

# Take it out again, by name or fingerprint
ruby trust.rb remove-key "Alice"
```

- A fingerprint may be typed or pasted with white space in it (spaces, tabs,
  the non-breaking spaces of a web page), quoted or not, with or without a
  leading `0x`.
- Only the fingerprint, your name for the person and the key's user ids are
  stored, not the key itself. A revoked key is refused.
- `trust.rb` lists these keys in their own section, separate from the
  scores, because they are there on your word and not because they checked
  a download.
- When a pinned builder (`bitcoin_verify.rb`), signer
  (`electrum_verify.rb`) or the signing key of `sparrow_verify.rb`,
  `trezor_verify.rb` or `bitbox_verify.rb` has such a key, the label appears next to them in
  `--sources`, in the `trust.rb` list, and in a line after `VERIFIED` when
  their signature counted for the download.
- Adding a key is your statement, and the script cannot check it. Only add
  a key you got from the person, or whose fingerprint you compared with
  them.
- Like the scores, the label is information for you: **it does not make any
  check less strict**, and it does not make the scripts accept signatures of
  keys that are not pinned in them.

The list is a YAML file at `~/.local/share/secure-download/trust.yml`
(`$XDG_DATA_HOME` is honoured; `$SECURE_DOWNLOAD_TRUST` overrides the path).
If the list cannot be read or written, verification
still succeeds and prints a warning.

## Files

| File | Purpose |
|---|---|
| `prysm_verify.rb` | Downloads and verifies Prysm binaries. |
| `ubuntu_verify.rb` | Verifies a downloaded Ubuntu ISO. |
| `bitcoin_verify.rb` | Downloads and/or verifies Bitcoin Core release files. |
| `electrum_verify.rb` | Downloads and/or verifies Electrum release files. |
| `sparrow_verify.rb` | Downloads and/or verifies Sparrow Wallet release files. |
| `trezor_verify.rb` | Downloads and/or verifies Trezor Suite desktop app files. |
| `bitbox_verify.rb` | Downloads and/or verifies BitBoxApp release files. |
| `trust.rb` | Shows the web of trust, confirms downloads and holds the keys of people you know personally. |
| `lib/secure_download.rb` | Code shared by the scripts. |
| `lib/secure_download/trust_store.rb` | The web of trust file. |
| `prysm_verify.example.yml` | Commented example config for `prysm_verify.rb`. |
| `ubuntu_verify.example.yml` | Commented example config for `ubuntu_verify.rb`. |
| `bitcoin_verify.example.yml` | Commented example config for `bitcoin_verify.rb`. |
| `electrum_verify.example.yml` | Commented example config for `electrum_verify.rb`. |
| `sparrow_verify.example.yml` | Commented example config for `sparrow_verify.rb`. |
| `trezor_verify.example.yml` | Commented example config for `trezor_verify.rb`. |
| `bitbox_verify.example.yml` | Commented example config for `bitbox_verify.rb`. |
| `README.md` | This file. |
