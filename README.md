# ⚡ Sovereign Secrets ⚡

Encrypted 1-to-1 messaging. No phone number, no account.
Separate app, same Sovereign brand: dark cards, shield-and-lightning icon,
lightning-style display font (Faster One, SIL OFL 1.1 — see THIRD_PARTY.md).
Android app (Kotlin, framework-only, no AndroidX/Google services) + a dumb
relay server. QR encode/decode is a vendored ZXing subset (Apache 2.0).

**Status: v0.2. NOT audited. Don't trust it with anything serious yet.**

## How it works

- Identity = EC P-256 keypair generated on your phone. Private key stored
  AES-GCM-encrypted under an Android Keystore key. Contact ID is
  `sov1_` + base64url(public key). Share by QR (contains only the public ID)
  or paste text. Verify the fingerprint (SHA-256 of public key) out-of-band.
  (v0.1 `veil1_` IDs are still accepted and migrated; same keys.)
- Messages: **Double Ratchet** (Signal-style). Initial handshake is
  "X3DH-lite" — HKDF over identity-ECDH + ephemeral-ECDH (no signed prekeys
  yet) — then DH ratchet + symmetric chain ratchet, skipped-message keys
  (capped), out-of-order delivery, replay rejection. Primitives only:
  P-256 ECDH, HKDF-SHA256, HMAC-SHA256, AES-256-GCM. No homebrew crypto.
  Forward secrecy: consumed message keys are deleted; post-compromise
  recovery after the next DH ratchet step.
- Relay is a postbox: ciphertext blobs addressed to a recipient ID, deleted
  on ack, purged after 7 days undelivered.
- App polls the relay every 5 seconds while open. **No push notifications,
  no FCM — deliberate.** Messages arrive when the app is open.
- Disappearing timer per chat (off / 1 min / 1 hour / 1 day), enforced
  locally on both ends via an expiry timestamp inside the encrypted payload.
- Session (ratchet) state is stored AES-GCM-encrypted under the Keystore key.

## What the relay sees

Recipient ID, sender ID, timing, blob size. **Never plaintext, never private
keys.** That metadata is real: whoever runs the relay can see who talks to
whom and when. IDs are public keys, not phone numbers, but they're stable
identifiers. No sealed sender yet.

## Audit path

Not audited. The plan to get there: publish the source open (this tree is
self-contained, vendored deps included for inspection), standard primitives
only, unit tests with protocol roundtrips (`tests/RatchetTest.kt` — ratchet,
out-of-order, skipped keys, replay/tamper/impostor rejection, QR roundtrip;
`tests/relay_test.py` — relay e2e + fuzz), then independent review. A real
cryptographic audit costs money and hasn't happened.

## Limitations (honest list)

- Not audited, no formal verification. Hand-composed protocol from standard
  parts — composition bugs are exactly what audits catch.
- No signed prekeys: first contact needs the recipient's identity key only
  (that's the point of the ID), but there's no prekey bundle / one-time
  prekeys, so initial-message forward secrecy is weaker than full X3DH.
- Simultaneous first messages from both sides: deterministic tie-break,
  the loser's initial messages are dropped (resend after reply).
- No push notifications. No group chat, media, or voice. Text only.
- Spam: anyone who knows your ID can queue blobs. No blocking yet.
- Identity is device-bound; lose the phone, lose the identity. No backup yet.
- Metadata at the relay (above). HTTPS relay strongly recommended.

## Use

1. Deploy the relay (see `relay/README.md`), get its HTTPS URL.
2. Install `SovereignSecrets-v0.2.apk` (sideload; installs over v0.1).
3. In app: set display name + relay URL, Save.
4. Share your QR/ID, scan or paste theirs. Compare fingerprints.
5. Chat.

## Build & test

`./build.sh` — manual aapt2/javac/kotlinc/d8/zipalign/apksigner.
`./run-tests.sh` — JVM ratchet/QR tests + relay e2e/fuzz.
Signing keystore lives outside the repo in `~/workspace/veil-signing/`
(same key as v0.1). Back it up privately; losing it breaks update-over-install.

Package: `com.arlo.veil` (internal only, invisible to users — kept so v0.2
installs over v0.1), minSdk 26, targetSdk 35, version 0.2 (code 2).
