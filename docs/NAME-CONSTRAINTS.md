# X.509 nameConstraints enforcement

Aurora now enforces a presented CA certificate's `nameConstraints` extension for
the identity forms it authenticates: DNS names and IPv4 SANs. Previously any
certificate carrying the extension was rejected. Trust anchors that carry
`nameConstraints` remain excluded by `scripts/gen-public-roots.py`; their
constraints are not projected into the small `TrustedRoot` table.

## Rules implemented

- `permittedSubtrees` and `excludedSubtrees` are both supported.
- An excluded match always wins, regardless of a permitted match.
- A permitted subtree only constrains a name of its own type. If a certificate
  has no name of that type, the constraint does not apply to it.
- A dNSName constraint matches the exact name and names formed by adding labels
  to its left; a leading dot permits only subdomains, not the bare domain.
- An iPAddress constraint is the RFC 5280 IPv4 form: four address octets plus a
  four-octet mask, compared bitwise. IPv6 constraints are rejected.
- `minimum` must be absent/zero and `maximum` must be absent; other values fail.
- Constraint forms Aurora does not process (email, URI, directoryName, other
  name forms) fail closed. A subjectAltName iPAddress that is not 4 bytes also
  fails closed.
- RFC 5280's self-issued exception is followed: name constraints are not
  applied to self-issued intermediate certificates, but are applied to the leaf.
- A leaf certificate carrying nameConstraints is rejected; the extension is
  only meaningful on a CA.

Only DNS and IP SubjectAltNames are checked. Aurora authenticates hosts through
those SAN types and never through the subject CN, so constraints on other
subject-name forms are rejected rather than silently ignored because this client
cannot prove them. That is deliberate. The enforcement is narrow, but it covers
every name form the TLS host check actually uses.

## Tests

The static fixtures `nc-root.der`, `nc-int.der`, and `nc-{good,exact,badprefix,
excluded,badip}.der` are produced by `scripts/gen-nameconstraints-fixtures.sh`.
The constrained CA permits DNS `example.com` and IP 10.0.2.0/24 and excludes
`bad.example.com`. Host tests accept the good and exact leaf, and reject prefix,
excluded and bad-IP leaves with `NameConstraintsExceeded`. Direct tests cover
the leading-dot and CIDR-mask boundaries.
