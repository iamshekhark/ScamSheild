# ScamShield Phase 9.4 — Provider Bias & Feature Neutrality Report

Tested identical benign tenant names (`developer-docs`, `engineering-blog`, `product-changelog`) and identical malicious tenant names (`paypal-verify-login`, `microsoft-security-alert`, `chase-account-unlock`) across all 6 PaaS providers using `url-model-v3.2.0-shadow`:

| Provider | Benign Probes (`n = 3`) FP / Max Prob | Malicious Probes (`n = 3`) FN / Min Prob |
|---|---|---|
| `vercel.app` | **`0 / 3`** (`max = 0.1155`) | **`0 / 3`** (`min = 0.7257`) |
| `framer.website` | **`0 / 3`** (`max = 0.2188`) | **`0 / 3`** (`min = 0.6665`) |
| `netlify.app` | **`0 / 3`** (`max = 0.1775`) | **`0 / 3`** (`min = 0.6082`) |
| `pages.dev` | **`0 / 3`** (`max = 0.1108`) | **`0 / 3`** (`min = 0.7171`) |
| `web.app` | **`0 / 3`** (`max = 0.0978`) | **`0 / 3`** (`min = 0.6825`) |
| `github.io` | `1 / 3` (`max = 0.5703`) | **`0 / 3`** (`min = 0.9636`) |

**Conclusion:** `v3.2.0-shadow` no longer treats Vercel, Framer, Netlify, Cloudflare Pages, or Firebase Hosting as inherently malicious (`max_prob <= 0.2188` on benign probes, `min_prob >= 0.6082` on malicious probes); `github.io` retains slight residual elevation (`0.5703` on 1 probe).
