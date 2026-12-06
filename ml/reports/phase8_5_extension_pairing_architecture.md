# Phase 8.5 — Extension Pairing Architecture

## Pairing Flow
1. **User initiates pairing on Dashboard** (`ExtensionConnect.tsx`): Authenticated user clicks **Generate Pairing Code** → `POST /functions/v1/extension-sync` (`action: "create_pairing_code"`).
2. **Short-lived single-use code**: `extension-sync` rate-limits to max 5 codes per 10 minutes per user, generates an 8-character unambiguous code (`ABCD-1234`), and stores its SHA-256 hash in `public.extension_pairing_codes` with a 10-minute expiration (`expires_at`).
3. **Code exchange in Extension** (`popup.js` → `background.js` `EXCHANGE_PAIRING_CODE` → `ScamApi.pairExtension`): Extension sends `pairing_code` and `device_name` to `extension-sync` (`action: "exchange_pairing_code"`).
4. **Atomic consumption & scoped token issuance**: `extension-sync` atomically sets `used_at = NOW()` (`WHERE used_at IS NULL AND expires_at > NOW()`), generates a 32-byte `ss_dev_<hex>` device token, stores `sha256(device_token)` and `token_prefix` in `public.extension_devices`, and returns the plaintext `device_token` once to the extension.
5. **Multi-device support & revocation**: Each browser installation holds its own `extension_devices` row and can be independently revoked from the dashboard (`action: "revoke_device"`).
