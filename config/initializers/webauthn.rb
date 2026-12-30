# frozen_string_literal: true

# Order is the registration preference. ES384 is NIST P-384 (COSE -35).
# ES256, ES512, and the RSA algorithms stay: the authenticators checked in
# with this repository are ES256 on P-256. webauthn 3.5.2 has no ML-DSA name.
WebAuthn.configure do |config|
  config.algorithms = %w[ES384 ES256 PS256 RS256 ES512 PS384 PS512]
end
