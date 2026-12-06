# ScamShield Phase 9.6 — Grouping Methodology

**Implementation:** `ml/phase9_6/grouping.py` (`canonicalize_and_group`)

Every URL is assigned **four** separate identifiers:
1. **`registrable_domain`**: PSL-aware eTLD+1 (`uipath.com`, `irctc.co.in`, `example.de`, IP literal for IPv4/IPv6).
2. **`hosting_provider`**: Matches known multi-tenant PaaS suffixes (`vercel.app`, `framer.website`, `netlify.app`, `pages.dev`, `github.io`, `web.app`, `firebaseapp.com`, `workers.dev`, `blogspot.com`, `000webhostapp.com`, `webflow.io`, `wixsite.com`, `herokuapp.com`, `gitlab.io`, `azurewebsites.net`) or `"independent_domain"`.
3. **`tenant_identifier`**: For PaaS URLs, `<rightmost_tenant_label>.<provider>` (e.g. `signincorrect.framer.website`, `app123.vercel.app`); otherwise `registrable_domain`.
4. **`evaluation_group_id`**: Equals `tenant_identifier` (isolating individual PaaS tenants across train/cal/test while keeping `hosting_provider` separate for provider-held-out evaluation).

**Limitations:** Nested subdomains on unknown multi-tenant providers not in `KNOWN_PAAS_PROVIDERS` fall back to `registrable_domain`.
