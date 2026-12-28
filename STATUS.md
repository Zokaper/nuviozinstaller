Last updated: 2026-12-28

| Branch | Version | Current work |
| --- | --- | --- |
| `main` | `3.1.0-alpha.2` | Published 2026-12-28 for Windows, universal Mac and signed Android, marked Important. Holds `claude/signing-fix` and `claude/wireguard-renewal` |
| `claude/wireguard-renewal` | after `3.1.0-alpha.2` | WireGuard steps for people without LocalDevVPN, and the "I see something else" fix. Not published |

## WireGuard steps (2026-12-28, `claude/wireguard-renewal`, not published)

- An iPhone without LocalDevVPN now gets three steps instead of a dead end: get WireGuard (QR code, continues by itself
  once it is installed), let Nuvio Z hand it its file, turn NuvioZ on. The daily-refresh walkthrough names the right VPN.
  An iPhone that still has LocalDevVPN keeps today's steps, and "I use WireGuard" / "I use LocalDevVPN" switches the walkthrough.
- The steps match Nuvio Z's own set-up from Debug 134 on. **Publish this only together with, or after, that app version**:
  an older Nuvio Z has no "Add to WireGuard" button outside its developer rows.
- **The tunnel works on an iPhone** (14 Pro, Nuvio Z Debug 134, 2026-12-28/29): renewed by hand, and from Shortcuts with Nuvio Z closed and the VPN
  off at the start. iOS lists it in Set VPN as "NuvioZ, WireGuard". A first install guided by these new steps has not been tried.
- `nzs_wireguard_reachable` (`37323d7`) tells our tunnel from LocalDevVPN, which answers at the same address.
- "I see something else" did nothing on every screen except Trust in 3.1.0-alpha.2 and probably earlier (the sheet was
  registered, then thrown away by the redraw). Fixed; every screen's sheet was opened in Edge, in all five variants.

## Apple refuses every sign-in made before 2026-12-26 (found 2026-12-28, `claude/wireguard-renewal`)

- **What happens.** Apple now wants every sign-in request to name the app it comes from and to carry a serial number.
  Without them it answers `-20970 "Your account information was entered incorrectly"` to every account, at the first
  step, which carries no password. Before that it was a bare 503 or -29004. The published `3.1.0-alpha.1` and every
  iPhone copy with an older signer are affected: they cannot sign in or renew. SideStore and iloader had the same.
- **Fix.** isideload 1.0.2 (iloader 2.4.8). Measured with `core/examples/init_probe.rs`, which sends only the first step:
  0.6.4 got -20970 on three servers, 1.0.2 got the password step on the same three.
- **Identities made earlier are dropped.** One made without a serial number got -29004 from the new requests (fresh ones,
  two servers; a long-trusted one was not tried, isideload itself also moved to a new key). So **every iPhone needs one
  renewal by hand, with a code from Apple.** Unattended renewals say so instead of asking Apple.
- A single 503 is no longer final: asked again for 10 seconds, then checked whether Apple is down for everybody.
- An address Apple doesn't know now gets `-1 "Unexpected response from IDMS Server"`, which we show as it is.
- Proven 2026-12-28 on Windows with a real account (`lab_iphone`): sign-in with a code, then signing and installing Nuvio Z
  Debug 132, extension included, on an iPhone 14 Pro. Not proven: renewing on the phone itself.
- **`3.1.0-alpha.2` is published** (2026-12-28), the files of run 52347185109 at `25937f0`: Windows, universal Mac and signed Android. The
  Windows one repaired Nuvio Z Debug on that iPhone from start to finish (2026-12-28), with the remembered sign-in. Not
  tried: the Mac and Android ones, and an account that is asked for a code. The published Windows alpha.1 showed the
  Important banner and updated itself to alpha.2, the first real run of that; Mac and Android updates are still untried.
- **Signing needs about three times the size of the app's program file for a moment** (1.2 GB for a Debug build, 0.9 GB for
  a release), because `macho-ac` lets a full buffer double when it adds the signature. On a PC with no memory left the
  installer's window simply went away (`memory allocation of 779118096 bytes failed`). Pressing Repair again was enough.

## Renewal and sign-in repair (2026-12-24, `claude/signing-fix`)

Report: a friend's iPhone could not renew. The app said, after a sign-in Apple accepted, "… is not registered to this
Apple Account (installed with another account?)"; a Repair from the Android installer reset the 7 days but renewing
still failed. The Repair used the friend's own account, so it was not cause 2. Cause 1 fits a phone that had lapsed, but not a
failure straight after the Repair, which registers the App IDs again. The exact message is **not** known: get the app's
own report (Settings, Keep Nuvio Z working, Copy a report) before calling this solved.

1. **App IDs expire after 7 days on a free account.** `selfsign::refresh` only looked them up. It now registers a
   missing one again with its App Group, as SideStore does on every refresh.
2. **Repair with another Apple Account** silently made a second Nuvio Z. Repair now stops (`otherAccount`), and a renewal
   finds the team that signed the copy instead of taking the account's first one.
3. **Identities made on `mac-ani.jkcoxson.com` / `ani.jkcoxson.com` are dead.** Probed 2026-12-24 with a made-up account:
   with the client info those servers report, Apple answers 503 before looking at the account; with the current one it
   goes on to the account. Upstream users see the same as -29004. A refused identity is replaced when a person is there,
   and an unattended renewal asks for one by hand.
4. **Identities already trusted are kept.** isideload 0.6 changed both the storage key and the client info; adopted
   blindly, every iPhone would have needed a new code. `core/src/identity.rs` keeps an identity with the client info it
   was made with. Android includes the same file by path.
5. **`signing.json` on main is live**: the server list and client info for new identities, read by every installer and
   iPhone from this version on, without an update. Validated in `identity.rs`; built-in values when it can't be had.
6. **An update can be signed without Apple** (`selfsign::sign_with_installed`): with the key, certificate and profiles the
   iPhone already holds, when the sign-in fails. It adds no days. Tested on a real IPA (`core/tests/offline_signing.rs`).
7. **Auto-release had been failing silently since 2026-12-13**: isideload 0.6 needs rootcause 0.13 and did not compile, and
   `bash -e` ended the job before the review or the issue. Both fixed; it now follows iloader's client info too.

**LocalDevVPN is off the App Store** (since about 2026-12-09; its README says so, and the id answers 404 in ten countries,
checked 2026-12-24). Phones that have it keep it, and it can be downloaded again from Purchases. **Someone new cannot get
it, so self-renewal cannot be set up on a new iPhone.** The installer's screen now says this and points to Repair. The
known way out is the WireGuard app talking to a small server inside Nuvio Z (`SideStore/em_proxy`, AGPL-3.0; SideStore has
it as "EMProxy (WireGuard) Server"). The maintainer said yes on 2026-12-24. The engine is on
`claude/wireguard-renewal` (`core/src/loopback.rs`, our own code on boringtun, tested on a computer only): next are the
app's export button and set-up screens, then an iPhone.

Not proven: every one of these on an iPhone. Android's own Repair with 0.6.4 needs a phone and an iPhone.

## Release and repository split

Release build-only run [40040796201](https://github.com/Zokaper/nuviozinstaller/actions/runs/40040796201)
passed Windows, universal Mac and signed Android at `674b6efb2d7923cd8f281730494879f08cfee630`.
The iPhone signer check also passed at that commit.
[v3.1.0-alpha.1 is published](https://github.com/Zokaper/nuviozinstaller/releases/tag/v3.1.0-alpha.1)
and marked latest, with those exact three CI artifacts plus `SHA256SUMS.txt`. The build-only run's
Publish job remains skipped: its existing artifacts were promoted with GitHub CLI, without a
rebuild. Package contents, Android version `3.1.0-alpha.1` / code `3010001`, the release certificate
(`75a9088d...ca5024e7`) and 16 KB ZIP alignment were verified locally. GitHub's uploaded asset
digests match the local checksums. Curated GitHub notes are in `release-notes/3.1.0-alpha.1.md`;
no in-app changelog was added.

The maintainer authorized publication with
agent-written GitHub release notes, approved merging the mobile split after its iOS test passed,
and deferred rebuilding older self-update test versions. No local compiler builds were restarted.

Nuvio Z's pinned signer build [40041440923](https://github.com/Zokaper/nuvio-z/actions/runs/40041440923),
test IPA [40041441881](https://github.com/Zokaper/nuvio-z/actions/runs/40041441881), and CI passed
at `fb63bbd26147f1621d2550fee1825699aa8ae046`. That split commit is now on mobile `main`.
The mobile app deliberately retains signer pin `c35952297ef1565021f108160ceb99687a447efe`.

## Apple sign-in investigation

Checked upstream on 2026-10-24. Latest published isideload is **0.5.0**, dated October 19;
the installer and mobile pinned signer use **0.4.6**. The
[0.4.6-to-0.5.0 source change](https://github.com/nab138/isideload/compare/8ca39b6203263e539408986e546c42e7c1cc3699...fc7a81a6de678aa707e05399ffafb8be0ad56921)
adds extension provisioning-profile reuse and changes the sideloader API; it does **not** change
Apple authentication. Later unreleased commits fix an example and change the default anisette
server. Nuvio Z supplies its own ordered servers and retains the server that made its saved identity.

[iLoader 2.4.0](https://github.com/nab138/iloader/releases/tag/v2.4.0), released October 22,
changes its default anisette server as a stability workaround. Subsequent reports still include
[-80045](https://github.com/nab138/iloader/issues/1039) (this report concerns SideStore nightly),
and [trusted-device 2FA failure using isideload 0.5.0](https://github.com/nab138/iloader/issues/1044).
[isideload issue 27](https://github.com/nab138/isideload/issues/27) remains open with an account-specific,
manual Windows workaround; it is not a shipped general fix. These reports cover different failure
modes and do not establish a universal outage or the number of affected accounts.

The maintainer reports that sign-in works in the app. No signing pins or stored identities changed;
there is no evidence that adopting 0.5.0 would fix this issue. A future upgrade must deliberately
update desktop and Android's TLS-patched vendor together and pass the signer build before the mobile
pin moves. Do not reset working credentials or pairing data to reproduce other accounts' failures.

## Remaining verification

Real Windows swap/restart, Mac replacement/restart and Android self-update confirmation remain
unverified. The older Windows `3.1.0-alpha.0` test build was stopped for memory; the older Android
build failed on a Windows file lock. The maintainer will test updates when one becomes available.
Automated test results and package checks do not count as these device tests.
