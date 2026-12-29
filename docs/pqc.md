# Post-quantum APIs

The post-quantum subsystem is off unless `mosip.kernel.keymanager.pqc.enabled=true`.
Existing RSA APIs are unchanged.

## Enable

1. Apply `db_scripts/mosip_keymgr/ddl/keymgr-pqc_key_store.sql` (or the `1.4.1_to_1.5.0` upgrade).
2. Create an AES-256 wrapping key in the keystore and set `mosip.kernel.keymanager.pqc.wrapping-key-alias`.
3. Grant roles. Empty role lists deny everyone.

```
mosip.kernel.keymanager.pqc.enabled=true
mosip.kernel.keymanager.pqc.backend=WRAPPED
mosip.kernel.keymanager.pqc.wrapping-key-alias=PQC_WRAP
mosip.kernel.keymanager.pqc.admin-roles=GLOBAL_ADMIN
mosip.kernel.keymanager.pqc.encrypt-roles=...
mosip.kernel.keymanager.pqc.decrypt-roles=...
mosip.kernel.keymanager.pqc.sign-roles=...
mosip.kernel.keymanager.pqc.read-roles=...
mosip.kernel.keymanager.pqc.migrate-roles=...
```

Default encryption suite: `MLKEM1024-ECDH-P384-SHA3-256`. Default signature suite: `ML-DSA-87`.
Minimum NIST category is 5 and hybrid encryption is required unless those policies are relaxed.

## Endpoints

All endpoints are `POST /v1/keymanager/pqc/...` and use the standard request/response wrapper.
Binary fields are unpadded base64url.

| Path | Role property |
|------|----------------|
| `/keys/generate`, `/rotate`, `/list`, `/retire`, `/revoke`, `/destroy`, `/rewrap` | `admin-roles` |
| `/keys/public`, `/keys/jwks`, `/verify` | `read-roles` |
| `/encrypt` | `encrypt-roles` |
| `/decrypt` | `decrypt-roles` |
| `/sign` | `sign-roles` |
| `/migrate` | `migrate-roles` |

## Backends

- `WRAPPED`: software ML-KEM / ML-DSA / ECDH keys sealed with a per-record key derived from an AES-256 key that stays in the HSM.
- `TOKEN`: private keys stay in a JCE token through a `TokenKeyStore` implementation. Current tokens have no composite combiner, so hybrid shared secrets are combined in process memory.

## Migration

`/pqc/migrate` re-encrypts or re-wraps RSA envelopes produced by Cryptomanager.
`REENCRYPT` uses a fresh data key. `REWRAP_HEADER` keeps the original data key and replaces only the key header.
