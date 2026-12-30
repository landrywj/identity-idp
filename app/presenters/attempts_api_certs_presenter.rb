# frozen_string_literal: true

class AttemptsApiCertsPresenter
  def certs
    return { keys: [] } unless IdentityConfig.store.attempts_api_signing_enabled

    { keys: published_keys }
  end

  private

  def published_keys
    signing_key = AttemptsApi::AttemptEvent::SigningKey
    keys = [jwk(signing_key.signing_key, IdpSignatures::ATTEMPTS_SIGNING_ALGORITHM)]
    legacy = signing_key.legacy_key
    keys << jwk(legacy, IdpSignatures::ATTEMPTS_LEGACY_ALGORITHM) if legacy
    keys
  end

  def jwk(key, algorithm)
    public_key = OpenSSL::PKey::EC.new(key.public_to_pem)
    JWT::JWK::EC.new(public_key).export.merge(alg: algorithm, use: 'sig')
  end
end
