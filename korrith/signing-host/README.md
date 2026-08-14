# Korrith attestation signing host (Part 2 — deployed separately)

The narrow Ed25519 signer. Holds the attestation **private key** and does one thing: sign the exact bytes it is
given. The app (`RemoteSigner`) calls it over the tailnet. A full compromise of the Korrith web VPS yields a
**sign-oracle while the attacker is resident**, never the key itself — evicting them restores integrity.

This host is **not** run by the app or the gate. It is a standalone service on a Tailscale-only host.

## Interface
- `POST /sign` `{ payloadB64 }` → `{ signature, publicKey, publicKeyId, algorithm, postQuantum:false }` (bearer auth)
- `GET /health` → `{ ok:true, publicKeyId }` (no auth; kid is public; no key material)

No key-export route. No other endpoints. Signs opaque bytes only (no canonicalization — the app owns that contract).

## Deploy
1. Provision the key material:
   - **New org:** `ORG_ID=<org> node scripts/provision-attestation-key.mjs` → prints the private key PEM once.
   - **Existing org (migration, preserves the kid):** `node scripts/migrate-attestation-key-to-signer.mjs --export`.
2. Write the PEM to `KORRITH_SIGNER_PRIVATE_KEY_PATH` as `0600`, owned by a dedicated `korrith-signer` user. Delete the printed copy.
3. Set env and run (systemd unit recommended; `Restart=on-failure`):
   ```
   KORRITH_SIGNER_PRIVATE_KEY_PATH=/etc/korrith-signer/att.pem \
   KORRITH_SIGNER_CREDENTIAL=<random-32B-hex> \
   KORRITH_SIGNER_BIND=<tailnet-ip> \
   PORT=8787 \
   node signing-host/server.mjs
   ```
4. Lock ingress to the tailnet (bind the tailnet IP and/or a `tailscale serve`/firewall rule). Never expose publicly.

## Cut over the app
1. Verify go/no-go BEFORE touching the app:
   `KORRITH_SIGNER_URL=http://<tailnet-ip>:8787 KORRITH_SIGNER_CREDENTIAL=… node scripts/migrate-attestation-key-to-signer.mjs --verify`
   — asserts the host reproduces **byte-identical** signatures under the **same kid**. ABORT on mismatch.
2. Set `KORRITH_SIGNER_URL` + `KORRITH_SIGNER_CREDENTIAL` in **every** runtime that can sign (app server and any
   worker/cron that issues attestations or proof replays), then deploy. Without them the app **fails closed**
   (honest "signing unavailable"), never a local key.
3. Prod smoke: issue a fresh attestation + verify it; verify a previously-issued one (same kid).
4. Only then remove the DB copy: `node scripts/migrate-attestation-key-to-signer.mjs --null-db-key --confirm`.

## Residual (deferred)
Existing DB **backups** still contain the migrated private key. Rotation to a signer-born key (rotation
machinery, deferred) is what fully closes that; the V1 rotation **seam** (multiple keys per org via `retiredAt`)
makes it addable without reshaping reads.
