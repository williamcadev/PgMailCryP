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
- Work around ISP SMTP filtering through a network tunnel to an external public
  IP with bidirectional TCP 25 and configurable PTR. WireGuard carries SMTP;
  SMTP TLS terminates at Stalwart on the installation server, not at an email
  gateway or reverse proxy on the external host.
- Webmail access is VPN-only. Do not expose the webmail through Cloudflare
  Workers, Cloudflare Tunnel or an HTTP reverse proxy. Cloudflare may be used
  for DNS only. Preserve local authenticated SMTP ingress and health probes.
- Minimize routing logs, never log bodies or credentials, and keep remote mail
  content blocked by default. Retain durable, sanitized failure diagnostics.
- The installer must configure and verify the selected components together.
  Do not call a local-only mail test a functional Internet release. Verify real
  incoming/outgoing SMTP, VPN web access, relay denial, outage recovery and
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

Validation: `pnpm check`, `pnpm test`, and explicit integration/browser tests
against disposable installations. Node 24 and Docker are available on Lenovo;
the development Mac does not have Docker. Never use real user accounts for
destructive authentication or key-publication tests.
