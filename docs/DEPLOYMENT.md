# Operator deployment — aaPanel, Nginx/Caddy and Cloudflare

PQVault 0.1.0-alpha is **experimental and unaudited**, not approved for protecting
real files or keys. Publishing the source/prerelease does not resolve the audited
provider, specialist format review, content review or device/memory gates in
HARDENING.md. These instructions do not grant SSH access or change infrastructure.

## aaPanel preparation

1. In **Website → Add site**, add `pqvault.sergiomeloni.com` as a static site
   (no PHP), initially rooted at `/www/wwwroot/pqvault.sergiomeloni.com`.
   Do not expose the aaPanel administration port through this site.
2. Verify release checksums/provenance before extracting the deploy archive.
   Upload it with aaPanel **File manager**, extract into a versioned directory
   outside the live root, and inspect its `site/` folder. Alternatively use the
   staging-only SSH script below. Never upload `.git`, node_modules, credentials
   or original user files.
3. Keep the prior complete release for rollback. First activation may copy the
   `site/` contents into the confirmed-empty site root. For later updates use
   aaPanel's **Site directory / Root directory** setting to select a complete
   versioned `site/` tree, updating matching include paths in the same Nginx
   configuration reload. Do not mix HTML/assets/hash maps from different builds.
   Do not delete an existing site or overwrite valuable data automatically.
4. In the main Nginx **Config** (inside `http {}`, not the site's server block),
   include the selected release's `site/security/jsonld-nginx.map`. aaPanel's
   main config is commonly `/www/server/nginx/conf/nginx.conf`; confirm its path
   in this installation. The map uses the original URL before `.html` rewrites.
5. In **Website → pqvault… → Conf**, inside its HTTPS `server {}`, include the
   matching `site/security/nginx-headers.conf`. Use absolute release paths.
   **Nginx add_header inheritance matters:** any `location` that has its own
   `add_header` must repeat the complete security-header include. Inspect
   aaPanel-generated cache/static/SSL/error locations as well.
6. Configure MIME types and route lookup as below, removing conflicting generic
   SPA/PHP rewrites. A missing page must return a real 404, never index.html/200:

```nginx
location / {
    limit_except GET HEAD { deny all; }
    try_files $uri.html $uri $uri/index.html =404;
}
error_page 404 /404.html;
```

The generated headers must apply to HTML, JS/CSS, errors and redirects. Generic
`operator/nginx.conf` and `operator/Caddyfile` are reference templates, not files
to paste over aaPanel's managed configuration. Adapt certificate/root/include
paths; keep aaPanel ownership and backups. Test the complete configuration with
the panel's Nginx test/reload action (or the installation's `nginx -t`) before
reloading. Local development did not validate aaPanel/Nginx/Caddy configuration.

## TLS and Cloudflare

In the site's **SSL** tab install a Cloudflare Origin Certificate (origin traffic
only) or Let's Encrypt certificate, protecting its private key outside the web
root. Set Cloudflare SSL/TLS to **Full (strict)**, never Flexible. Coordinate a
single HTTP→HTTPS redirect; disable duplicate aaPanel **Force HTTPS** rules if
they conflict or loop. Caddy operators should adapt the included Caddy template
instead of enabling a second web server on aaPanel's occupied ports.

Restrict origin ingress to maintained Cloudflare IP ranges/authenticated origin
access; keep administrative SSH/panel access on separate restricted paths.
Disable Rocket Loader, Email Obfuscation, Web Analytics/Browser Insights/RUM,
Zaraz, Auto Minify, injected challenges/Apps and body/CSP-transforming rules.
Check aaPanel WAF, anti-CC, monitoring and acceleration plugins for injected
scripts or header changes. Do not relax CSP to accommodate them.

HSTS including subdomains may be enabled **only after verifying HTTPS for every
covered subdomain**. Do not enable preload speculatively. Cloudflare terminates
TLS and can replace assets; it remains a delivery trust dependency.

### Disable managed robots.txt and Network Error Logging

The operator reported on 2026-12-29 that the live domain receives Cloudflare's
managed `robots.txt` Content Signals and `NEL`/`Report-To` headers. These are
edge features, not PQVault build output. The following changes are **operator
actions only**; this development session has not changed Cloudflare or the server.
Select the zone containing `pqvault.sergiomeloni.com` and check other affected
hostnames before changing zone-wide settings.

For **managed robots.txt**, open **Security → Settings**, filter **Bot traffic**,
then open **AI Crawler and Agent access policies**. Turn **Enable Bot Preference
Sync off** and save. In dashboard layouts that instead expose **AI Crawl Control
→ Signals → Managed robots.txt** or **Manage your robots.txt**, disable managed
robots.txt/choose the option to leave the origin file unchanged. Do not select
Content Signals Policy as a substitute for disabling injection. Confirm the
origin already serves the bundled `robots.txt` with HTTP 200; otherwise Cloudflare
may supply its own policy. Reload the edge URL and compare it byte-for-byte with
the selected release: it must contain `User-agent: *`, `Allow: /` and
`Sitemap: https://pqvault.sergiomeloni.com/sitemap.xml`, without a Cloudflare
managed block or Content Signals. Keep the owner's indexing approval; do not
replace this with `Disallow: /` or noindex. Separate AI crawler blocking rules
are not automatically removed by turning off robots.txt management.

For **Network Error Logging (NEL)**, open the zone's **Network** settings and
turn **Network Error Logging Monitoring off**. Dashboard names/availability vary
by plan. Cloudflare also documents the zone setting at
`GET /zones/{zone_id}/settings/nel` and the opt-out at
`PATCH /zones/{zone_id}/settings/nel`; an authorized operator can use that API
when the toggle is unavailable, checking the current schema and successful
disabled setting. Never put a Cloudflare token in this repository, a web root or
a shared command transcript. If the setting is not editable, the dashboard/API
opt-out does not remove active headers, or a permanent opt-out is required,
contact Cloudflare Support/account team for the product-level `nel___enable`
opt-out. Do not merely hide the headers at Nginx: Cloudflare adds them afterward.

NEL can cause browser-generated reports of request URLs, timing and network
conditions to Cloudflare. It is not application telemetry and must be disabled
for the intended privacy posture; CSP `connect-src 'none'` and a zero
`success_fraction` are not evidence that network-error reporting is off.
After saving, verify **fresh edge responses** on HTML, assets, robots.txt and
errors: no active `NEL` policy and no Cloudflare `Report-To` group `cf-nel` (or
equivalent reporting endpoint) should remain. If headers persist, treat the
opt-out as unverified and escalate rather than claiming success. Browsers may
retain previously learned policies until their advertised `max_age` expires or
is explicitly cleared; absent headers on a new response do not immediately
erase every visitor's cached policy. Recheck with a fresh browser profile and
retain the edge checks in future deployment acceptance.

References: [Cloudflare managed robots.txt](https://developers.cloudflare.com/bots/additional-configurations/managed-robots-txt/),
[NEL privacy and opt-out](https://developers.cloudflare.com/network-error-logging/),
and [NEL dashboard setting](https://developers.cloudflare.com/network-error-logging/get-started/).

## Optional SSH staging

Requires Node 24+, SSH and rsync on the operator's machine. This verifies every
site file against the release manifest and rejects symlinks/extra files. Use SSH
agent/config authentication; do not put passwords/tokens in script arguments.

```sh
bash operator/stage.sh --host USER@HOST --source /absolute/extracted/site --release v0.1.0-alpha
# Explicit opt-in; stages only and refuses an existing release destination:
bash operator/stage.sh --host USER@HOST --source /absolute/extracted/site --release v0.1.0-alpha --apply
```

No host is defaulted. Without `--apply`, no SSH/network operation occurs.
With it, only `/www/wwwroot/pqvault.sergiomeloni.com-releases/RELEASE/site` is
created/uploaded. The script does not activate the site, delete files, restart
services, use sudo, edit aaPanel, install certificates, or change DNS/firewalls.
Verify the uploaded tree and use the panel to activate/reload as above.

## Verify origin and edge before accepting traffic

Replace `ORIGIN_IP` explicitly. Run origin checks from an authorized management
host if the firewall restricts direct access. Do not open the origin publicly
just to run these commands. With a Cloudflare Origin Certificate, provide its
official CA using `--cacert /trusted/path/origin-ca.pem`; **do not use `-k`**.

```sh
curl --fail-with-body --resolve pqvault.sergiomeloni.com:443:ORIGIN_IP \
  -D - -o /dev/null https://pqvault.sergiomeloni.com/en/
curl --fail-with-body -D - -o /dev/null https://pqvault.sergiomeloni.com/en/
curl -sS -D - -o /dev/null https://pqvault.sergiomeloni.com/not-a-route
curl --fail-with-body -D - -o /dev/null https://pqvault.sergiomeloni.com/it/documentazione/ml-kem-768
curl --fail-with-body https://pqvault.sergiomeloni.com/robots.txt
curl --fail-with-body https://pqvault.sergiomeloni.com/sitemap.xml -o /tmp/pqvault-sitemap.xml
```

Also check one actual `/assets/*.js` and CSS path from the HTML. Require
`connect-src 'none'`, exact per-page JSON-LD script hash, no unsafe-inline/eval,
Trusted Types, frame-ancestors none, X-Frame-Options DENY, nosniff, no-referrer and
the full permissions policy, on success/errors/assets. Confirm 404 status for the
missing route; compare edge bytes against the verified build and purge stale
HTML. Check the browser console for CSP/worker errors and run synthetic recovery,
encryption/signature checks with all target browsers. Retain the previous release
for rollback; do not lower security settings to make a test pass.
Inspect the full header output for `NEL`, `Report-To` and reporting endpoints
added by Cloudflare. Compare `/robots.txt` with the release's own file, not just
its status code or presence of a sitemap; use the opt-outs above if it differs.

The user explicitly approved discoverability: robots allows crawling, pages are
index/follow and the sitemap remains. Warnings and AI-assisted draft attribution
remain visible. Indexing/citation is not guaranteed. Server activation, DNS,
certificates, firewall/Cloudflare settings and all origin/edge checks remain the
operator's work; none was performed by this development session.
