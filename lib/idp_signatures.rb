# frozen_string_literal: true

# IdP signature algorithms.
#
# ML-DSA-65 (RFC 9964) is the target. jwt 3.3.2 cannot sign or verify it:
# its algorithms are HMAC, RSA, ECDSA, and RSA-PSS, and 3.4.0 did not add
# ML-DSA. saml_idp v0.26.1-18f signs only RSA (rsa-sha1 through rsa-sha512).
# Relying parties that require RS256, rsa-sha256, or ES256 cannot verify an
# ML-DSA token yet. This file does not implement a signature, a KEM, or a
# hybrid. It names the stopgap those libraries can already verify.
module IdpSignatures
  # OIDC ID tokens, logout hints, and push-notification SETs.
  # Stopgap: RS256 with an RSA key of at least 3072 bits. jwt verifies
  # RS256, and so do relying parties that pin it. ES384 (NIST P-384) is
  # not used here because the OIDC artifacts are RSA keys. A new EC
  # private key is not committed. Files under artifacts.example are public
  # RSA-2048 test keys and are not this minimum.
  OIDC_SIGNING_ALGORITHM = 'RS256'
  OIDC_MIN_RSA_BITS = 3072
  # Logout accepts every algorithm still advertised. Both keys are RS256;
  # the previous key stays in the JWKS until tokens it signed expire.
  OIDC_VERIFICATION_ALGORITHMS = [OIDC_SIGNING_ALGORITHM].freeze

  # SAML responses. saml_idp has no ML-DSA method and no ECDSA method, so
  # NIST P-384 is not available. Stopgap: rsa-sha256 with RSA-3072.
  SAML_SIGNATURE_METHOD = 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'
  SAML_MIN_RSA_BITS = 3072

  # Attempts API. The signing key is already an EC key, and jwt verifies
  # ES384 (ECDSA on secp384r1, NIST P-384). A previous P-256 key may stay
  # in the JWKS until events signed with ES256 expire.
  ATTEMPTS_SIGNING_ALGORITHM = 'ES384'
  ATTEMPTS_CURVE = 'secp384r1'
  ATTEMPTS_LEGACY_ALGORITHM = 'ES256'
  ATTEMPTS_LEGACY_CURVES = %w[prime256v1 secp256r1].freeze

  module_function

  # Refuses an undersized key only for deployed artifacts. Checked-in
  # examples are RSA-2048 and are loaded outside the datacenter, including
  # when Rails.env is production locally.
  def enforce_rsa!(key, minimum_bits:, label:, enforce: nil, reason: nil)
    return unless applied?(enforce)
    return if rsa_at_least?(key, minimum_bits)

    bits = key.is_a?(OpenSSL::PKey::RSA) ? key.n.num_bits : 'not-rsa'
    why = reason || 'until jwt and saml_idp can verify ML-DSA'
    raise "#{label} must be RSA-#{minimum_bits} or larger #{why} " \
          "(got #{bits}). Example RSA-2048 files are not production keys."
  end

  def rsa_at_least?(key, minimum_bits)
    key.is_a?(OpenSSL::PKey::RSA) && key.n.num_bits >= minimum_bits
  end

  def applied?(enforce)
    return enforce unless enforce.nil?

    Rails.env.production? && Identity::Hostdata.in_datacenter?
  end
end
