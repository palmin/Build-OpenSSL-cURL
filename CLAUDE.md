# CLAUDE.md

Guidance for working with this directory, which builds the native networking stack
(**libcurl + OpenSSL + libssh2**) used by the FTP app in the parent `Files` project.

## What this is

A **customized fork of jasonacox/Build-OpenSSL-cURL**, with two local additions vs.
upstream:
- it also builds **libssh2** (stock jasonacox does not), and
- it patches curl's SFTP backend (`custom-curl-libssh2.c`).

The C sources and intermediate build dirs live only here; the main repo vendors just the
resulting headers + xcframeworks. The output is consumed by `Files/LibCurl/`, whose
Swift/ObjC code (`LibCurl-Object.m`, `OpenSSL+Helper.m`, `CertificateTrust.m`, …) wraps
the binaries in a `LibCurl.framework` that all apps link.

## Pinned versions

Set at the top of `build.sh`:
- OpenSSL **3.5.10** (3.5 is LTS, supported to April 2030). Brings post-quantum key
  exchange: TLS clients send `X25519MLKEM768` plus a classic `X25519` share by default,
  so servers without ML-KEM still negotiate in one round trip, at the cost of a ~1.6 KB
  ClientHello instead of ~400 bytes.
- libcurl **8.1.2**
- libssh2 **1.11.1 + fork** — from `github.com/palmin/libssh2` branch `shellfish-1.11.1`
  (the one ShellFish and Working Copy build), pinned in `libssh2-build.sh` to commit
  `c67cddaf79b8fb553a5596d9385a69acd8367120` (cloned fresh each run). Has the
  CVE-2026-55200 packet-length fix and the ML-KEM hybrid KEX code, which compiles only
  against OpenSSL 3.5 or newer (`src/openssl.h` checks `OPENSSL_VERSION_NUMBER`) and
  puts `mlkem768x25519-sha256`, `mlkem768nistp256-sha256` and `mlkem1024nistp384-sha384`
  first in the KEX list, followed by `sntrup761x25519-sha512` and its `@openssh.com`
  name (its own `sntrup761.c`, no OpenSSL needed) for OpenSSH 9.0 to 9.8 servers. Since
  `b39ada98` a failed hash of a hybrid's shared secret or a failed random source ends the
  key exchange with an error, where the ML-KEM hybrids went on without keys and sntrup761
  called `abort()`. It also
  verifies OpenSSH 10.6's `ssh-mldsa44-ed25519` host keys (OpenSSL 3.5's ML-DSA-44), last
  in the host key order so servers keep presenting the key a client has stored; curl's
  `convert_ssh2_keytype` has no constant for it, so Files' `LibCurl-Object.m` names it from
  the key blob. `libssh2_session_hostkey_offered` and `libssh2_session_hostkey_prove` read
  the host keys OpenSSH announces after login (`hostkeys-00@openssh.com`) and ask the
  server to prove one (`hostkeys-prove-00@openssh.com`), RSA keys included, which Files
  uses to learn a server's ML-DSA key, or its RSA key in place of a 256 bit curve key,
  through the host key hooks below. Only the first announcement is kept, so the blobs
  handed out stay valid for the session, and a proof works on its own copy of the key
  (since `99730e8c`; before, a second announcement during a proof made it read freed
  memory, as Files passes libssh2's own blob). It also signs with `ssh-mldsa44-ed25519` user keys from
  OpenSSH key files and their `ssh-mldsa44-ed25519-cert` certificates, and
  `libssh2_session_server_sign_algorithms` returns the server's `server-sig-algs`.
  `libssh2_userauth_failure_methods` gives the methods and partial success flag of the
  last `SSH_MSG_USERAUTH_FAILURE`, which ShellFish uses for two-step logins; curl does not
  call it.
- Until `dc687ec6` those hybrids failed about one handshake in 256: the classical secret
  lost leading zero bytes before hashing. One test run rarely shows that, so after
  touching KEX code loop a few thousand logged-in handshakes against the SFTP test
  server (the lister and loop are in `Files/Plans/libssh2-pq-update.md`).
- nghttp2 1.55.1 — present but **disabled** in our build (no HTTP/2)

### libssh2 build flags

- Upstream `b89858b8` stopped offering 3DES, Blowfish, RC4, CAST, the MD5 and RIPEMD-160
  MACs and MD5-derived encrypted PEM keys unless opted in. Files must keep working with
  old servers, so `libssh2-build.sh` passes `-DLIBSSH2_*_ENABLE` in `LEGACY_ALGOS` for
  3DES, MD5, MD5 PEM and RIPEMD-160; libssh2 lists them last, so a server only gets them
  when it offers nothing better. After moving the pin, compare the offered lists before
  and after with the lister in `Files/Plans/libssh2-pq-update.md` so nothing drops out
  unnoticed.
- The minimum OS is pinned with `-m*-version-min` (macOS 13.1 like curl, 14.0 for iOS and
  tvOS). Without it clang takes the SDK's own version, which shipped slices claiming iOS
  26.5 and macOS 26.0 to apps deploying to 18.2 and 15.2. Check with
  `otool -l <slice>.a | grep -A4 LC_BUILD_VERSION`.
- Blowfish, RC4 and CAST (`blowfish-cbc`, `arcfour`, `arcfour128`, `cast128-cbc`) are
  deliberately left off. OpenSSL 3 keeps those ciphers in its legacy provider, which
  neither libssh2 nor the app loads, so a session that negotiated one failed when the
  cipher was initialised; offering them only made a server that also had 3DES pick a
  cipher that could not work. 3DES, HMAC-MD5 and HMAC-RIPEMD160 are in the default
  provider and work. Enabling them again means loading the legacy provider first.

### OpenSSL version checks in the scripts

The OpenSSL scripts branch on the version string for no-bitcode builds and the tvOS
`fork()` patches. They used to test `openssl-3.0*`, so any newer 3.x silently took the
1.1 path (bitcode on, no tvOS patches); they now test `openssl-3*`. When moving to 4.x,
grep for `openssl-3` and `"3"*` in `build.sh`, `build-curlonly.sh` and `openssl/` first.
Several `sed` patches there match nothing in 3.0 or 3.5 (`async_posix.h`,
`ui_openssl.c`, the `-e` engine edit of `15-ios.conf`); they are harmless leftovers.

## How to build

From this directory:
```bash
./build.sh -b -d -e      # the script itself prints this as the recommended invocation
```
- `-b` no bitcode (forced anyway for OpenSSL 3.x)
- `-d` no HTTP/2 (skip nghttp2)
- `-e` OpenSSL engine support

This is a long, host-specific compile (real Xcode SDKs, ~tens of minutes). Only rebuild
when bumping curl/OpenSSL/libssh2 versions or changing `custom-curl-libssh2.c`.
`clean.sh` removes intermediates; build state is otherwise reused between runs.

`build-curlonly.sh` takes the same flags and skips the OpenSSL and libssh2 stages, reusing
their existing outputs. Minutes rather than tens of minutes when only curl changed. Its
last step (archiving Mac binaries) fails on a missing `/tmp/openssl-*` because that stage
was skipped; the xcframeworks are already written by then, so it is harmless.

### Autoconf feature detection is not to be trusted

curl's configure decides several features with **run** tests, which it skips in favour of a
free "yes" when cross compiling. iOS and tvOS genuinely cross compile; the Mac slices build
natively, so their probes really run, and a probe that fails to *compile* silently reads as
"feature absent". curl 8.1.2's IPv6 probe is a K&R `main()`, which clang 16+ rejects outright
(`-Wimplicit-int`), so Mac shipped without IPv6 for a while: AAAA-only hosts would not
resolve, literal IPv6 addresses failed, and `CURLOPT_IPRESOLVE` was ignored. Hence the
explicit `--enable-ipv6` in `CONF_FLAGS`.

After any rebuild, check the features actually landed rather than assuming, per arch:
```bash
nm -arch arm64 LibCurl/libs/libcurl.xcframework/macos-arm64_x86_64/libcurl.a | grep _Curl_ipv6works
```
`FTPTests/IPv6ResolutionTests.testBundledCurlSupportsIPv6` asserts this from the app side on
every platform, so `scripts/pre-release-tests` catches a regression here.

## Build stages

`build.sh` runs the stages in order, each via its own sub-script:

1. **OpenSSL** — `openssl/openssl-build.sh` → `phase1` (Mac, Catalyst, tvOS) + `phase2`
   (iOS). Outputs per-platform static libs/headers into
   `openssl/{Mac,iOS,iOS-simulator,tvOS,tvOS-simulator}/`.
2. **libssh2** — `libssh2/libssh2-build.sh` clones the palmin fork, then for each
   platform/arch runs CMake (`CRYPTO_BACKEND=OpenSSL`, static, zlib compression) against
   the OpenSSL outputs from step 1. Produces `libssh2/libssh2.xcframework`. (libssh2 is
   **not** added to the `archive/` dir — only this xcframework is produced.)
3. **nghttp2** — skipped because of `-d`.
4. **libcurl** — `curl/libcurl-build.sh` downloads curl 8.1.2, then **overwrites
   `lib/vssh/libssh2.c` with `custom-curl-libssh2.c`** (the SFTP-backend patch, which adds
   e.g. `statvfs`/SFTP-quota handling). Configures each slice with `--with-libssh2=`
   pointing at the matching libssh2 install dir and `--with-ssl=` at the matching OpenSSL
   dir, with HTTP/most protocols disabled (see `CONF_FLAGS`). Builds Mac (x86_64+arm64),
   iOS arm64, iOS-sim (x86_64+arm64), tvOS arm64, tvOS-sim (x86_64+arm64).
5. **Assembly** — `build.sh` lipos the slices and emits
   `libcurl/libcrypto/libssl.xcframework` into
   `archive/libcurl-8.1.2-openssl-3.5.10-nghttp2-NONE/xcframework/` (and into the
   `example/iOS Test App`). `cacert.pem` is also refreshed from curl.se.

## Wiring the output back into the app (manual copy step)

The four xcframeworks consumed by the Xcode project live in `Files/LibCurl/libs/`. After a
build, copy the freshly produced ones over:
- `libcurl.xcframework`, `libcrypto.xcframework`, `libssl.xcframework` from
  `archive/libcurl-8.1.2-openssl-3.5.10-nghttp2-NONE/xcframework/`
- `libssh2.xcframework` from `libssh2/libssh2.xcframework`

The xcframework Info.plists list the same libraries in a different order on every build;
restore the committed ones (`git checkout -- LibCurl/libs/*/Info.plist`) unless the set of
slices changed.

There is **no automated step** that copies into `Files/LibCurl/libs/`; it is done by hand
when the stack is rebuilt. Headers used by `LibCurl/` live under `Files/LibCurl/curl/`.

## Files of note

- `build.sh` — top-level orchestrator and version pins
- `custom-curl-libssh2.c` — our replacement for curl's `lib/vssh/libssh2.c`. Besides the
  `x-` SFTP commands it writes `SSH key exchange: <method>` as an info line right after
  each handshake. Files' `LibCurl-Object.m` reads that line and applies its policy for key
  exchange that is not post-quantum in the host key callback, before authenticating, so
  carry the line forward when moving to a newer curl. It also has
  `curl_libssh2_set_hostkey_hooks`, which `LibCurl-Object.m` calls once: one hook is asked
  for a host key preference before the handshake when no known_hosts file chose one, and
  the other gets the libssh2 session once the SFTP channel is open, both with the
  `CURLOPT_SSH_HOSTKEYDATA` pointer. Carry those forward too.
- `openssl/openssl-build.sh` (+ `phase1`/`phase2`) — OpenSSL build
- `libssh2/libssh2-build.sh` — libssh2 build (clones palmin fork, CMake per platform)
- `curl/libcurl-build.sh` — curl build + patch application
- `clean.sh` — remove intermediate build outputs
- `stage.sh` — upstream S3 CI staging helper (not used in our local flow)
