# ScamShield Phase 9.2 — Shared-Hosting & Hard-Negative Fixture Dataset

**File:** `scamshield-intelligence/fixtures/phase9_2_shared_hosting_fixtures.csv`  
**Total Controlled Fixtures:** `17` (`9` `CONFIRMED_MALICIOUS`, `8` `CONFIRMED_LEGITIMATE`)

- **Malicious Hosted / Compromised Fixtures (`9`):**
  - `5` OpenPhish FN fixtures (`signincorrect.framer.website/`, `www.slp.gdmaoka.com/`, `www.wlu.gdmaoka.com/`, `caixa.seuapoioempresarial.com/`, `ra-krxu.vercel.app/`)
  - `3` brand-impersonation PaaS fixtures (`paypal-verify-session.vercel.app/login`, `microsoft-signin-alert.netlify.app/`, `sbi-kyc-update.github.io/verify`)
  - `1` malicious external redirect fixture (`auth-redirect.pages.dev/?next=https://evil-collect.xyz/steal`)
- **Legitimate Counterexamples (`8`):**
  - `2` normal Framer websites (`studio-portfolio.framer.website/`, `acme-design-system.framer.website/docs`)
  - `2` normal Vercel deployments (`nextjs-starter-docs.vercel.app/`, `open-telemetry-demo.vercel.app/dashboard`)
  - `2` normal GitHub Pages docs (`pytorch.github.io/tutorials/`, `rust-lang.github.io/book/`)
  - `1` normal Netlify docs (`docs-preview.netlify.app/guide`)
  - `1` legitimate custom domain on shared hosting (`blog.custom-engineering.org/`)
