require 'rails_helper'

RSpec.describe 'WebAuthn registration algorithms' do
  let(:algorithms) { %w[ES384 ES256 PS256 RS256 ES512 PS384 PS512] }
  let(:fixtures) { Object.new.extend(WebAuthnHelper) }

  it 'prefers ES384 and keeps the weaker algorithms' do
    expect(WebAuthn.configuration.algorithms).to eq(algorithms)
  end

  it 'offers that preference order when creating a credential' do
    options = WebAuthn::Credential.options_for_create(
      user: { id: '1', name: 'user@example.com', display_name: 'user@example.com' },
    )

    expect(options.pub_key_cred_params.map { |param| param[:alg] }).to eq(
      algorithms.map { |name| COSE::Algorithm.by_name(name).id },
    )
    expect(options.pub_key_cred_params.first).to include(alg: -35)
  end

  it 'uses the same order in the browser enrollment list' do
    source = Rails.root.join('app/javascript/packages/webauthn/enroll-webauthn-device.ts').read
    body = source[/SUPPORTED_ALGORITHMS: COSEAlgorithm\[\] = \[(.*?)\]/m, 1]
    listed = body.scan(/COSEAlgorithm\.(\w+)/).flatten

    expect(listed).to eq(algorithms)
  end

  it 'keeps ES256 because the authenticators in this repository are ES256 on P-256' do
    [
      fixtures.attestation_object,
      fixtures.platform_auth_attestation_object,
    ].each do |encoded|
      attestation = WebAuthn::AttestationObject.deserialize(
        Base64.decode64(encoded),
        WebAuthn.configuration.relying_party,
      )
      key = COSE::Key.deserialize(attestation.credential.public_key)

      expect(attestation.credential.algorithm).to eq('ES256')
      expect(key.alg).to eq(-7)
      expect(key.crv).to eq(1)
    end

    stored = COSE::Key.deserialize(Base64.decode64(fixtures.credential_public_key))

    expect(COSE::Algorithm.find(stored.alg).name).to eq('ES256')
    expect(stored.crv).to eq(1)
    expect(WebAuthn.configuration.algorithms).to include('ES256')
  end
end
