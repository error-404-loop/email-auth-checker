# Email Auth Checker

Client-side SPF, DMARC, MX, and DKIM checker for a domain. The page queries public DNS-over-HTTPS from the browser, flags the RFC 7208 10-lookup SPF limit, and can copy a helpdesk ticket summary.

Live site: [https://error404loop.com/email-auth-checker/](https://error404loop.com/email-auth-checker/)

## Privacy

Email Auth Checker is a static page. Lookups go from the visitor’s browser to Cloudflare DNS-over-HTTPS (`cloudflare-dns.com`), with Google DNS (`dns.google`) as a fallback. There is no backend server and no tracking. Only public DNS records are requested.

## What it does

- Normalizes pasted input such as `user@contoso.com` or `https://contoso.com/` to `contoso.com`
- Optional DKIM selector; blank checks Microsoft 365 `selector1` and `selector2`
- Example chips for `microsoft.com`, `cloudflare.com`, and `github.com`
- Shareable links via `?domain=example.com`
- Four diagnostic cards: SPF, DMARC, MX, DKIM
- Overall Pass / Warnings / Issues banner and **Copy Ticket Summary**

### SPF

- Missing SPF or multiple `v=spf1` records (PermError)
- Recursive lookup count for `include:` and `redirect=`, plus `a`, `mx`, `ptr`, and `exists`
- `X / 10 DNS lookups` badge and expandable include-chain breakdown
- Terminal policy: `-all` HardFail, `~all` SoftFail, `?all` Neutral, `+all` Pass/Dangerous

### DMARC

Parses `p=`, `sp=`, `pct=`, `rua=`, `ruf=`, `adkim=`, and `aspf=` from `_dmarc.<domain>`.

### MX

Sorted by priority, with provider detection for Microsoft 365 / Exchange Online, Microsoft 365 GCC High, Google Workspace, Proofpoint, Mimecast, Barracuda, and Cloudflare Email Routing (`mx.cloudflare.net` and `cf-emailsecurity.net`).

### DKIM

Checks `_domainkey` TXT keys and follows CNAME delegation used by Microsoft 365.

## Run locally

No build step. Serve the folder with any static file server:

```bash
python3 -m http.server 8080
```

Then visit `http://localhost:8080`.

## GitHub Pages

This repository is plain HTML, CSS, and JavaScript. GitHub Pages can serve it from `main` / root:

1. Open the repository **Settings**.
2. Go to **Pages**.
3. Set **Source** to **Deploy from a branch**.
4. Choose branch **main** and folder **/ (root)**.
5. Save. After GitHub publishes the site, open the Pages URL for this repository.

`.nojekyll` is included so GitHub Pages serves the files as-is.

If the user site is `error404loop.com`, a project site for this repository is typically published at `https://error404loop.com/email-auth-checker/`.

## Tests

Core parsing, SPF lookup counting, DMARC/MX/DKIM analysis, and ticket formatting live in `js/core.js` and run in Node:

```bash
node --test tests/core.test.js
```

## License

MIT. See [LICENSE](LICENSE). Copyright (c) 2026 Ryan Becker.
