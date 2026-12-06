# Phase 10.3 — Version 15 Backup Report

## Backup Location
`backups/phase10_3/inspect-website-v15/`

## Retrieval Method
Downloaded directly from hosted Supabase project `twrdubnndhgbqlaeeabl` prior to deploying version 16:
```powershell
npx supabase functions download inspect-website --remote=twrdubnndhgbqlaeeabl --use-api --workdir "backups/phase10_3/inspect-website-v15"
```

## Preserved Hosted Metadata (Pre-Deploy v15)
- **Function:** `inspect-website` (`222fdf5b-db77-4e6d-8fd5-544ae1eb7efa`)
- **Version:** `15`
- **Status:** `ACTIVE`
- **Verify JWT:** `true`
- **Import Map:** `false`
- **Hosted `ezbr_sha256`:** `78c32260de97d4dc3094522f699fe682799b9df5e98f99dd3c052e4f389fa152`

## Downloaded Files & SHA-256 Checksums
| File | SHA-256 |
|------|---------|
| `backups/phase10_3/inspect-website-v15/supabase/functions/inspect-website/index.ts` | `0da166a02ac0f89a3fca292e5b5b0d787fd2ac190aa25519a6ddfe12988c1a46` |
| `backups/phase10_3/inspect-website-v15/supabase/functions/_shared/cors.ts` | `d520dba1772d079d7342465fe301d9c2010e0c36b7e6d91efb967f1678b5bf6d` |
| `backups/phase10_3/inspect-website-v15/supabase/functions/_shared/detectionEngine.ts` | `f6e14f9ef5bd739ad56b8ace0360d5345c8e59b6feeb916aba935fc5d8447288` |
| `backups/phase10_3/inspect-website-v15/supabase/functions/_shared/geminiClient.ts` | `584929e128d605d167126eead6ad1c27c8b3c90ab0d32b5570596719b10887f8` |

## Recoverability Verification
- All shared dependencies imported by `inspect-website/index.ts` (`_shared/cors.ts`, `_shared/detectionEngine.ts`, `_shared/geminiClient.ts`) are present in the backup directory.
- No import map is used (`import_map: false`).
- Rollback command if needed:
  ```powershell
  npx supabase functions deploy inspect-website --remote=twrdubnndhgbqlaeeabl --use-api --workdir "backups/phase10_3/inspect-website-v15" --yes
  ```
