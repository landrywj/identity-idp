# frozen_string_literal: true

class OpenidConnectCertsPresenter
  # Primary and secondary keys are both published during rotation. The
  # secondary key is the previous signing key.
  KEYS = Rails.application.config.oidc_public_key_queue.map do |key|
    {
      alg: IdpSignatures::OIDC_SIGNING_ALGORITHM,
      use: 'sig',
    }.merge(JWT::JWK.new(key).export)
  end.freeze

  def certs
    {
      keys: KEYS,
    }
  end
end
