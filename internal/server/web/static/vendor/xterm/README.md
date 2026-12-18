# Vendored: xterm.js

The terminal of the remote console (docs/plan.md, "Remote console"), embedded in the server and served under `/static/vendor/xterm/`.

Downloaded 2026-12-13 from the npm registry, with the user's approval, and checked against the registry's SHA-512 integrity values before unpacking. Unpacked with Python's tarfile `data` filter; no npm, no install scripts (neither package has any).

| Package | Version | Licence | Tarball | npm integrity (SHA-512) |
|---|---|---|---|---|
| `@xterm/xterm` | 6.0.0 | MIT | https://registry.npmjs.org/@xterm/xterm/-/xterm-6.0.0.tgz (SHA-256 `908e66e04af6c8dc6b00dd3b54de088e2e81e5ed866284fd6c2fb3c2d1c7a3f6`) | `sha512-TQwDdQGtwwDt+2cgKDLn0IRaSxYu1tSUjgKarSDkUM0ZNiSRXFpjxEsvc/Zgc5kq5omJ+V0a8/kIM2WD3sMOYg==` |
| `@xterm/addon-fit` | 0.11.0 | MIT | https://registry.npmjs.org/@xterm/addon-fit/-/addon-fit-0.11.0.tgz (SHA-256 `26003b4517a132b64e4ff228fd88a5fda3fff5e606c76093f6dcff772e9ecec0`) | `sha512-jYcgT6xtVYhnhgxh3QgYDnnNMYTcf8ElbxxFzX0IZo+vabQqSPAjC3c1wJrKB5E19VwQei89QCiZZP86DCPF7g==` |

Files kept: `xterm.js` and `xterm.css` (from `@xterm/xterm`: `lib/`, `css/`), `addon-fit.js` (from `@xterm/addon-fit`: `lib/`), and both licences. `SHA256SUMS` lists the kept files.

Checked before keeping them:
- no `eval`, `new Function`, `fetch`, `XMLHttpRequest`, `WebSocket`, `Worker` or `innerHTML` in `xterm.js`;
- the only URLs in it are XML namespace names and one MDN link in a message;
- `document.cookie` appears only in a bundled helper (`getCookieValue`) that the terminal does not need; MiniRMM's session cookie is HttpOnly in any case;
- it creates `<style>` elements at run time, which the dashboard's CSP blocks, so the console page needs `style-src 'self' 'unsafe-inline'` (scripts stay `'self'` only).

To update: download the new tarballs, compare their SHA-512 with the registry's `dist.integrity`, repeat the checks above, replace the files, update this table and `SHA256SUMS`.
