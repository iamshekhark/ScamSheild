# Phase 10.4A — Completeness Semantics Analysis

## What `Inspection Completeness: COMPLETE` Currently Means
In `supabase/functions/inspect-website/index.ts` (`assessInspectionCompleteness`, lines 379–514):
- `"failed"`: `fetchError` occurred.
- `"incomplete"`: challenge/interstitial detected, HTTP status in `{401, 403, 429}` or `>= 500`, or `bodyText.length < 40`.
- `"partial"`: `bodyText.length < 200`.
- `"complete"`: **Everything else** (`bodyText.length >= 200`, no `fetchError`, no detected challenge, non-error HTTP status) — returning `"Full HTML/DOM text and metadata extracted for inspection."`

## Is `COMPLETE` Justified for `accounts.google.com/v3/signin/identifier`?
**No.**
1. `readBodyWithCap(res, MAX_BODY_BYTES)` truncated the `948,723`-byte HTML document at `524,288` bytes (`512 KB`).
2. `readBodyWithCap` does **not** return a `truncated: boolean` flag (nor `bytesRead` / `contentLength`), so `assessInspectionCompleteness` has **no visibility** into whether the HTML body was cut off mid-document.
3. Because the truncated 512 KB prefix produced `strippedLen >= 200` (before `.slice(0, 3500)`), `assessInspectionCompleteness` reported `state: "complete"` (`"Full HTML/DOM text and metadata extracted for inspection."`) even though ~424 KB of the HTML — including the entire `<form>` and `<input type="password">` login UI — was never read or parsed.

## Distinction Capabilities
| Page Type | Can Current Inspector Distinguish? |
|-----------|------------------------------------|
| Static page (`< 512 KB`, `>= 200` chars text) | Yes (`complete`) |
| Minimal JS SPA shell (`< 40` chars text) | Yes (`incomplete` via `isSpa`) |
| Redirect-only / meta-refresh (`< 150` chars) | Yes (`incomplete`, `redirect_interstitial`) |
| **Truncated HTML (`> 512 KB`) where forms/UI sit past byte 524,288** | **No — falsely reports `complete`** |
| **JS-rendered login UI on a page with `>= 200` chars static text** | **No — falsely reports `complete`** |
