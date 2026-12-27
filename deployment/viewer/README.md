# Standalone document viewer on Cloudflare

The public build serves files from `/viewer/` with Cloudflare Workers Static Assets. Two short URLs redirect there. A request for a different page sharing the same prefix continues to the existing site. Document processing stays in the browser. The deployment uses no storage bindings or document upload handler.

## Prepare an approved release

Use the strict bundle without portal options. Check its source revision and record the SHA-256 of `SHA256SUMS.txt` independently when approving the artifact. Use that value as `APPROVED_SUMS_SHA256` during deployment. Set `VIEWER_HOST` to the intended public hostname. The generated policy limits resource URLs to that host.

```sh
node scripts/test-viewer-assemble.mjs
node deployment/viewer/prepare.mjs "https://${VIEWER_HOST}" "${APPROVED_SUMS_SHA256}"
wrangler deploy --config deployment/viewer/wrangler.jsonc --route "${VIEWER_HOST}/viewer*" --dry-run
```

The preparation step reads `target/viewer-strict/` and replaces only `target/cloudflare-viewer/`. It verifies the release digest, file list, checksums, browser integrity attributes and integration settings before staging any files. The local preview accepts a loopback origin such as `http://127.0.0.1:8796`. Prepare the public origin again before deploying.

## Publish and verify

Review the route and current Worker version, then repeat the dry run command without `--dry-run`. Check both short URLs, the decoded files and the response policies against the approved release.

```sh
node deployment/viewer/verify.mjs "https://${VIEWER_HOST}" "${APPROVED_SUMS_SHA256}"
```

Open a synthetic sample document in a browser. Keep the active Worker version and checksums with the release record. Restore a previously verified Worker version if a later update fails.
