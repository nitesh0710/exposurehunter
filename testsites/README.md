# Synthetic test websites

Two fictional sites used by the test suite and for local demos. **Every credential-looking string in
`shop/assets/*.js` is synthetic random data generated for testing; none is valid anywhere.**

- `shop.synthetic.test`: deliberately misconfigured (missing headers, weak cookie, version banner,
  directory listing, public source map, public OpenAPI file, synthetic secrets, staging/internal host
  references, an out-of-scope redirect at `/go`, a link to the cloud metadata IP that must never be fetched).
- `secure.synthetic.test`: well configured (HSTS, CSP, security.txt, secure cookie, HTTP->HTTPS redirect).

Both use self-signed certificates, so TLS inspection reports "certificate does not validate".
They are only reachable because the development override sets `SCANNER_PRIVATE_ALLOWLIST`.
