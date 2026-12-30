# frozen_string_literal: true

# Partner authentication and key transport.
#
# ML-DSA is the signature target. jwt 3.3.2 and jwt 3.4.0 verify HMAC,
# RSA, ECDSA, and RSA-PSS, so partner signatures use an algorithm those
# releases already verify. ML-KEM is the key-transport target. jwe 1.1.1
# and jwe 1.1.2 expose RSA-OAEP and RSA-OAEP-256, with no ML-KEM name
# and no config path that selects one. This file only names those
# library algorithms. It does not implement a signature, a KEM, or a hybrid.
module PartnerCrypto
  # private_key_jwt and RISC. RS256 stays so a partner with an existing
  # RSA certificate can still authenticate. ES384 is ECDSA on secp384r1
  # (NIST P-384) for a partner that rotates to a P-384 certificate.
  # Inbound RS256 is accepted below 3072 bits during that overlap.
  SIGNATURE_ALGORITHMS = %w[RS256 ES384].freeze
  EC_CURVE = 'secp384r1'

  # DPoP. ES256 and RS256 stay. ES384 is the P-384 algorithm a new proof
  # key can use. An RS256 proof key stays at the size jwt already allows.
  DPOP_ALGORITHMS = %w[ES256 RS256 ES384].freeze

  # jwe implements RSA-OAEP-256 as OpenSSL OAEP with SHA-256. New
  # ciphertext uses it. In a datacenter the RSA key is at least 3072
  # bits. RSA-OAEP (SHA-1) still decrypts so stored events can be read.
  JWE_ALG = 'RSA-OAEP-256'
  JWE_LEGACY_ALG = 'RSA-OAEP'
  JWE_DECRYPT_ALGS = [JWE_ALG, JWE_LEGACY_ALG].freeze
  RSA_MIN_BITS = 3072
  TRANSPORT_REASON = 'until the jwe gem supports ML-KEM'

  module_function

  def enforce_transport_key!(key, label:, enforce: nil)
    IdpSignatures.enforce_rsa!(
      key,
      minimum_bits: RSA_MIN_BITS,
      label:,
      enforce:,
      reason: TRANSPORT_REASON,
    )
  end

  def decrypt(compact_jwe, key)
    alg = jwe_header(compact_jwe).fetch('alg')
    unless JWE_DECRYPT_ALGS.include?(alg)
      raise JWE::DecodeError, "refusing key management algorithm #{alg}"
    end

    JWE.decrypt(compact_jwe, key)
  end

  def jwe_header(compact_jwe)
    header_json, = JWE::Serialization::Compact.decode(compact_jwe)
    JSON.parse(header_json)
  end
end
