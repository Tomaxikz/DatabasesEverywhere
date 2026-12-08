# Security policy

Only the latest published release receives security fixes; fixes are not
backported to older builds.

Report vulnerabilities privately through
[GitHub Security Advisories](https://github.com/Tomaxikz/DatabasesEverywhere/security/advisories/new)
or a private ticket on [Discord](https://discord.com/invite/FJGQAbtyWN).
Do not post vulnerability details in public issues or channels.

Include the tested version, affected component, reproduction steps, and
potential impact. Check the latest release when possible.
If available, include the output of `dbev build-info` so
maintainers can identify the exact binary even when a version tag was reused.

Allow time for a fix before public disclosure. Test only systems you are
authorized to assess, and do not access or modify other users' data.

## Migrating TLS certificates

dbev prefers hybrid X25519MLKEM768 key exchange for TLS 1.3 and keeps
classical groups available for older clients. Certificate rotation is a
separate step. An RSA certificate can still authenticate a hybrid connection.

1. Inventory the public certificates and issuing CAs for the database gateway
   (`tls.cert`), API (`api.ssl.cert`), Tether (`tether.cert`), and any proxy
   that terminates TLS. Inspect the leaf public key and each issuer's signature
   with `openssl x509 -in certificate.pem -noout -text`.
2. Test an ML-DSA-65 certificate chain with each client and proxy before
   rotating a shared listener. Each listener serves one configured identity.
   Clients without ML-DSA support will fail once that identity changes.
3. For mutual TLS, distribute a trust bundle containing both CAs to all peers
   first. For Tether, use `tether.ca` and preserve each node's single DNS name.
   Restart nodes to load the bundle, then rotate leaf certificates and matching
   keys one node at a time. Verify fresh connections in both directions before
   retiring the old CA. Update any client certificate pins during the rollout.
