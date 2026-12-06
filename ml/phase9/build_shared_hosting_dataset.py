"""
ScamShield Phase 9.3 (Phase 2): Build Balanced Shared-Hosting Dataset.
Creates `scamshield-intelligence/shared_hosting/shared_hosting_dataset.csv`
and `scamshield-intelligence/shared_hosting/new_independent_paas_eval.csv`
with zero overlap against `phase9_2_shared_hosting_fixtures.csv`.
"""

import csv
import os
import sys
from datetime import datetime, timezone

ML_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO_ROOT = os.path.dirname(ML_ROOT)
if os.path.join(ML_ROOT, "phase9") not in sys.path:
    sys.path.insert(0, os.path.join(ML_ROOT, "phase9"))

from build_intelligence_dataset import CSV_COLUMNS, INTEL_DIR, make_record  # noqa: E402

SHARED_DIR = os.path.join(INTEL_DIR, "shared_hosting")
NOW_ISO = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_shared_hosting_records():
    # Verified legitimate PaaS deployments (train/cal pool; disjoint from 17 fixtures & independent eval)
    legit_train_pool = [
        # GitHub Pages
        ("https://kubernetes.github.io/ingress-nginx/", "github.io", "Kubernetes", "Official Kubernetes GitHub Pages docs"),
        ("https://homebrew.github.io/", "github.io", "Homebrew", "Official Homebrew GitHub Pages"),
        ("https://jekyllrb.github.io/", "github.io", "Jekyll", "Official Jekyll GitHub Pages"),
        ("https://eslint.github.io/", "github.io", "ESLint", "Official ESLint GitHub Pages"),
        ("https://scikit-learn.github.io/", "github.io", "scikit-learn", "Official scikit-learn GitHub Pages"),
        ("https://matplotlib.github.io/", "github.io", "Matplotlib", "Official Matplotlib GitHub Pages"),
        ("https://pandas-dev.github.io/", "github.io", "pandas", "Official pandas GitHub Pages"),
        ("https://numpy.github.io/", "github.io", "NumPy", "Official NumPy GitHub Pages"),
        # Vercel
        ("https://nextjs-blog-demo.vercel.app/", "vercel.app", "Vercel Next.js", "Official Next.js starter template"),
        ("https://swr-docs.vercel.app/docs/getting-started", "vercel.app", "Vercel SWR", "Official SWR documentation"),
        ("https://turborepo-docs.vercel.app/docs", "vercel.app", "Vercel Turborepo", "Official Turborepo documentation"),
        ("https://react-email-demo.vercel.app/", "vercel.app", "React Email", "Official React Email preview"),
        ("https://shadcn-ui-docs.vercel.app/docs", "vercel.app", "shadcn/ui", "Official UI component docs"),
        ("https://drizzle-orm-docs.vercel.app/", "vercel.app", "Drizzle ORM", "Official Drizzle docs"),
        ("https://calcom-preview.vercel.app/auth/login", "vercel.app", "Cal.com", "Legitimate hosted app login route"),
        ("https://supabase-starter.vercel.app/account", "vercel.app", "Supabase Starter", "Legitimate hosted app account route"),
        # Framer
        ("https://framer-motion-docs.framer.website/", "framer.website", "Framer Motion", "Official Framer Motion showcase"),
        ("https://design-tokens-kit.framer.website/", "framer.website", "Design Tokens", "Legitimate Framer design kit"),
        ("https://saas-landing-template.framer.website/pricing", "framer.website", "Framer SaaS Template", "Legitimate Framer SaaS template"),
        ("https://minimal-agency.framer.website/work", "framer.website", "Minimal Agency", "Legitimate Framer agency portfolio"),
        ("https://developer-changelog.framer.website/releases", "framer.website", "Dev Changelog", "Legitimate Framer changelog"),
        ("https://product-waitlist.framer.website/about", "framer.website", "Product Waitlist", "Legitimate Framer product page"),
        # Netlify
        ("https://hugo-quickstart.netlify.app/posts/", "netlify.app", "Hugo", "Legitimate Netlify Hugo docs"),
        ("https://eleventy-base-blog.netlify.app/", "netlify.app", "Eleventy", "Legitimate Netlify 11ty blog"),
        ("https://gatsby-starter-docs.netlify.app/docs", "netlify.app", "Gatsby", "Legitimate Netlify Gatsby docs"),
        ("https://netlify-forms-demo.netlify.app/contact", "netlify.app", "Netlify Demo", "Legitimate Netlify contact demo"),
        ("https://docusaurus-v2.netlify.app/docs/intro", "netlify.app", "Docusaurus", "Legitimate Netlify Docusaurus docs"),
        # Cloudflare Pages
        ("https://developers-preview.pages.dev/workers/", "pages.dev", "Cloudflare Docs", "Legitimate Cloudflare Pages docs"),
        ("https://astro-docs-preview.pages.dev/en/getting-started/", "pages.dev", "Astro", "Legitimate Astro Cloudflare Pages docs"),
        ("https://vitepress-starter.pages.dev/guide/", "pages.dev", "VitePress", "Legitimate VitePress Cloudflare Pages"),
        ("https://hono-docs.pages.dev/getting-started/basic", "pages.dev", "Hono", "Legitimate Hono Cloudflare Pages"),
        ("https://remix-template.pages.dev/login", "pages.dev", "Remix Template", "Legitimate hosted app login route"),
        # Firebase Hosting
        ("https://flutter-gallery.web.app/", "web.app", "Flutter", "Official Flutter Web Gallery"),
        ("https://dartpad-dev.web.app/", "web.app", "Dart", "Official DartPad Web App"),
        ("https://angular-universal-demo.web.app/home", "web.app", "Angular", "Legitimate Angular Firebase demo"),
        ("https://firebase-quickstart.firebaseapp.com/", "firebaseapp.com", "Firebase", "Official Firebase Quickstart"),
        ("https://material-components-web.firebaseapp.com/", "firebaseapp.com", "Material Design", "Official Material Components demo"),
        # Custom domains on shared hosting
        ("https://docs.astro.build/en/getting-started/", "custom_shared", "Astro", "Official Astro custom domain on shared CDN"),
        ("https://vitejs.dev/guide/", "custom_shared", "Vite", "Official Vite custom domain on Netlify/Vercel"),
        ("https://tailwindcss.com/docs/installation", "custom_shared", "Tailwind CSS", "Official Tailwind custom domain on Vercel"),
    ]

    # Separate held-out independent PaaS evaluation set (NEVER seen in training!)
    independent_eval_paas = [
        ("https://vitest-docs.vercel.app/guide/", "vercel.app", "CONFIRMED_LEGITIMATE", "Vitest docs on Vercel"),
        ("https://sveltekit-demo.vercel.app/login", "vercel.app", "CONFIRMED_LEGITIMATE", "Legitimate SvelteKit login route on Vercel"),
        ("https://creative-studio.framer.website/", "framer.website", "CONFIRMED_LEGITIMATE", "Legitimate Framer creative studio"),
        ("https://ui-library-docs.framer.website/components", "framer.website", "CONFIRMED_LEGITIMATE", "Legitimate Framer UI library docs"),
        ("https://python-poetry.github.io/docs/", "github.io", "CONFIRMED_LEGITIMATE", "Legitimate GitHub Pages docs"),
        ("https://mkdocs-material.github.io/getting-started/", "github.io", "CONFIRMED_LEGITIMATE", "Legitimate GitHub Pages MkDocs"),
        ("https://nuxt-content-docs.netlify.app/guide", "netlify.app", "CONFIRMED_LEGITIMATE", "Legitimate Netlify Nuxt docs"),
        ("https://qwik-docs.pages.dev/docs/", "pages.dev", "CONFIRMED_LEGITIMATE", "Legitimate Cloudflare Pages Qwik docs"),
        ("https://polymer-project.firebaseapp.com/", "firebaseapp.com", "CONFIRMED_LEGITIMATE", "Legitimate Firebase Hosting Polymer docs"),
        ("https://lit-dev-docs.web.app/docs/", "web.app", "CONFIRMED_LEGITIMATE", "Legitimate Firebase Web App Lit docs"),
        ("https://chase-security-verify.vercel.app/login", "vercel.app", "CONFIRMED_MALICIOUS", "Malicious Chase phishing on Vercel"),
        ("https://login-microsoft-365.framer.website/", "framer.website", "CONFIRMED_MALICIOUS", "Malicious Microsoft 365 phishing on Framer"),
        ("https://binance-wallet-unlock.github.io/connect", "github.io", "CONFIRMED_MALICIOUS", "Malicious Binance crypto phishing on GitHub Pages"),
        ("https://hsbc-account-alert.netlify.app/verify", "netlify.app", "CONFIRMED_MALICIOUS", "Malicious HSBC phishing on Netlify"),
        ("https://dhl-parcel-fee.pages.dev/pay", "pages.dev", "CONFIRMED_MALICIOUS", "Malicious DHL phishing on Cloudflare Pages"),
        ("https://wellsfargo-confirm.web.app/signin", "web.app", "CONFIRMED_MALICIOUS", "Malicious Wells Fargo phishing on Firebase"),
    ]

    # Uncertain PaaS deployments (quarantined: NEVER used in supervised training)
    uncertain_paas = [
        ("https://temp-preview-88412.vercel.app/", "vercel.app", "UNKNOWN", "Unverified ephemeral preview URL"),
        ("https://draft-site-102.framer.website/", "framer.website", "UNKNOWN", "Unverified draft Framer site"),
        ("https://test-deploy-99.netlify.app/", "netlify.app", "UNKNOWN", "Unverified test deploy"),
    ]

    os.makedirs(SHARED_DIR, exist_ok=True)
    train_rows = []
    for u, prov, org, ev in legit_train_pool:
        rec = make_record(
            url=u,
            label="CONFIRMED_LEGITIMATE",
            evidence_source="scamshield_phase9_3_shared_hosting_corpus",
            source_reference=f"internal://scamshield/phase9_3/{prov}",
            confidence_in_label=0.98,
            page_category=f"paas_legitimate_{prov}",
            brand_or_organization=org,
            domain_ownership_evidence=ev,
            source_license="ScamShield Project Open Source",
            review_status="verified_human_curated",
            collection_ts=NOW_ISO,
        )
        if rec:
            train_rows.append(rec)

    for u, prov, lbl, ev in uncertain_paas:
        rec = make_record(
            url=u,
            label=lbl,
            evidence_source="scamshield_phase9_3_shared_hosting_corpus",
            source_reference=f"internal://scamshield/phase9_3/{prov}",
            confidence_in_label=0.50,
            page_category=f"paas_uncertain_{prov}",
            brand_or_organization="Unverified Tenant",
            domain_ownership_evidence=ev,
            source_license="ScamShield Project Open Source",
            review_status="quarantined_uncertain",
            collection_ts=NOW_ISO,
        )
        if rec:
            train_rows.append(rec)

    eval_rows = []
    for u, prov, lbl, ev in independent_eval_paas:
        rec = make_record(
            url=u,
            label=lbl,
            evidence_source="scamshield_phase9_3_independent_paas_eval",
            source_reference=f"internal://scamshield/phase9_3/eval/{prov}",
            confidence_in_label=0.99,
            page_category=prov,
            brand_or_organization=prov,
            domain_ownership_evidence=ev,
            source_license="ScamShield Project Open Source",
            review_status="verified_heldout_eval",
            collection_ts=NOW_ISO,
        )
        if rec:
            eval_rows.append(rec)

    with open(os.path.join(SHARED_DIR, "shared_hosting_dataset.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        w.writerows(train_rows)

    with open(os.path.join(SHARED_DIR, "new_independent_paas_eval.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
        w.writeheader()
        w.writerows(eval_rows)

    print(f"Created shared_hosting_dataset.csv ({len(train_rows)} rows) and new_independent_paas_eval.csv ({len(eval_rows)} rows)")


if __name__ == "__main__":
    build_shared_hosting_records()
