# PgMailCryP: selected architecture

The user selected the following architecture for the first functional version.
Preserve it when continuing implementation, installation, recovery or upgrades.

- Encrypt outgoing subject, body and attachments with OpenPGP on the sender's
  device before transmission. Keep encrypted drafts and sent copies. Do not
  silently fall back to server-readable compose or send paths.
- Private OpenPGP keys and their passphrases stay on user devices. Provide
  encrypted offline exports and independent contact fingerprint comparison.
  Server TLS, DKIM and WireGuard keys are distinct server credentials.
- Keep Stalwart, the application, durable mail queues and final message storage
  on the installation's own server. For this installation that server is Lenovo.
- The installer offers two Internet SMTP transports, chosen explicitly by each
  administrator: direct (the user's router forwards TCP 25 and the ISP allows it
  both ways) or an external VPS when port 25 cannot or should not be opened.
  Keep both supported. Measure outgoing TCP 25 before accepting direct mode and
  never infer incoming reachability from it. This installation uses the VPS.
- The VPS mode is a network tunnel to an external public IP with bidirectional
  TCP 25 and configurable PTR. WireGuard carries SMTP;
  SMTP TLS terminates at Stalwart on the installation server, not at an email
  gateway or reverse proxy on the external host.
- Webmail access is private, through exactly one selected mode. This
  installation uses a Tor v3 onion service with mandatory client authorization;
  VPN-only HTTPS remains supported for other installations. Tor mode publishes
  no web port or web DNS record: Tor reaches the application through a private
  Unix socket. Never start an onion service without authorized clients. Do not
  expose the webmail through Cloudflare Workers, Cloudflare Tunnel or an HTTP
  reverse proxy. Cloudflare may be used for DNS only. Preserve local
  authenticated SMTP ingress and health probes.
- Bundled accounts never collect an email address. The server draws a random
  identifier that is both the login and the mailbox (`<id>@<domain>`); the user
  chooses only a pseudo, carried in the encrypted protected headers, never the
  public SMTP envelope. Self-registration exists only when the installer opens
  it (`--registration open`); this installation shares its server that way.
  Each self-registration consumes one single-use, expiring invitation code
  drawn by the administrator; only its hash is stored.
  Members write only to the server's own addresses until the administrator
  opens external sending (organization setting, enforced at send, retry and
  delivery); administrators are never restricted.
- Bundled accounts have no password. Sign-in is the server-drawn identifier
  plus the OpenPGP key: the browser opens the private key with its passphrase
  (from the device or the encrypted backup file) and signs a single-use,
  origin-bound server challenge, verified against the published key. The
  passphrase and private key never reach the server; password sign-in is
  refused. Account creation generates the key in the browser for the reserved
  address, requires the encrypted backup download, and creates the account
  only with that signed public key.
- Bundled accounts change their security settings (TOTP, backup codes,
  passkeys, key rotation or replacement) only after a fresh signature with the
  key, bound to origin, account and session (10 minutes). Keys are protected
  with Argon2id; rotation keeps the fingerprint, replacement publishes the old
  key revoked, and a revocation certificate retires a lost key without a
  session. Sign-in attempt limits count per account, because Tor gives every
  visitor the same address.
- Elevated accounts require the key signature, TOTP and a passkey. Only Tor
  mode, where Tor Browser disables passkeys, accepts key and TOTP without a
  passkey; TOTP stays mandatory. Tor Browser erases device storage on exit, so
  the encrypted key backup is required before the account exists.
- Incoming Internet mail that is not PGP/MIME encrypted is refused with 550
  inside the SMTP transaction (Stalwart DATA hook), never accepted then
  bounced. An administrator may accept plaintext explicitly (organization
  setting, default refuse); this installation refuses it. The one exception:
  a null-sender delivery report (RFC 3464) naming one of this server's own
  submissions and addressed to its sender is recorded as a status code on that
  recipient, then discarded, never stored.
- External correspondents find mailbox keys through an Autocrypt header on
  sent mail and, when enabled, a WKD listener (openpgpkey.<domain>, port 443
  forwarded by the VPS tunnel or the router) that serves static public keys
  only, read-only, from a separate container. It is not the webmail and not an
  HTTP proxy to the application. It is off unless the administrator enables it
  (`wkd.mjs enable`): that publishes a public-key-only port and DNS record,
  never a webmail one. The same listener may also serve the static MTA-STS
  policy at mta-sts.<domain> (`wkd.mjs mta-sts`), nothing else. This
  installation enables both (2026-12-04), MTA-STS in enforce mode. TLS-RPT is
  not published: its reports arrive as plaintext mail, which is refused.
  DMARC is p=quarantine without rua, for the same reason.
- The browser code carries a published SHA-256 manifest
  (/pgmailcryp-client.json) and a strict CSP (own scripts, no eval). Present
  the fingerprint honestly: it detects tampering only when compared with an
  independent build.
- Contact books (compared fingerprints) are kept on the device and on the
  server only encrypted to and signed by the mailbox key. Server-suggested
  internal correspondents are never trusted without fingerprint comparison.
- Minimize routing logs, never log bodies or credentials, and keep remote mail
  content blocked by default. Retain durable, sanitized failure diagnostics.
- The installer must configure and verify the selected components together.
  Do not call a local-only mail test a functional Internet release. Verify real
  incoming/outgoing SMTP, the selected Tor or VPN web access, relay denial, outage recovery and
  device-side decryption before declaring the version functional.

Existing Cloudflare and relay implementations remain legacy capabilities;
their presence is not authorization to choose them for this installation.
Do not promise perfect encryption or globally zero-access mail: an ordinary
incoming email is visible at its receiving SMTP server before encryption,
and SMTP routing metadata remains visible. Web-delivered cryptographic code
also remains a trust boundary until an independently verifiable client exists.

Keep installation domains, IPs, credentials, generated keys and user data out
of Git. Back up existing native instances before upgrades or removal; preserve
the exact recovery image and user-held OpenPGP key backups.

Operations: `infra/server/doctor.mjs` (read-only diagnosis), the monitor timer
(alerts from outside the vault), weekly restore tests and version checks in
`routine.sh`, guided `offsite-setup`, and `maintenance.mjs upgrade`, which runs
the disposable preflight installation first, then backs up, installs, checks
and rolls back by itself on failure. Keep every image a retained backup names
(`*.pgm.images.json`) when pruning. The preflight proves outage recovery and
real decryption (`e2e-check.mjs`) and its tested app image is reused, not
rebuilt; `vps-update.mjs` updates the VPS with its own rollback;
`dns.mjs plan|apply` publishes every record only after a reviewed diff (never
changes the DMARC policy without `--dmarc`); `infra/local/wizard.mjs` guides a
first installation. Full disk or quota: temporary 452 at DATA, never a bounce.

Validation: `pnpm check`, `pnpm test`, and explicit integration/browser tests
against disposable installations. Node 24 and Docker are available on Lenovo;
the development Mac does not have Docker. Never use real user accounts for
destructive authentication or key-publication tests.
