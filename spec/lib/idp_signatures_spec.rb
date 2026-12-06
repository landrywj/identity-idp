require 'rails_helper'

RSpec.describe IdpSignatures do
  let(:rsa_2048) { OpenSSL::PKey::RSA.new(2048) }
  let(:rsa_3072) { OpenSSL::PKey::RSA.new(3072) }

  describe '.enforce_rsa!' do
    it 'accepts a deployed RSA-3072 key' do
      expect do
        described_class.enforce_rsa!(
          rsa_3072,
          minimum_bits: described_class::OIDC_MIN_RSA_BITS,
          label: 'OIDC primary signing key',
          enforce: true,
        )
      end.not_to raise_error
    end

    it 'rejects a deployed RSA-2048 key' do
      expect do
        described_class.enforce_rsa!(
          rsa_2048,
          minimum_bits: described_class::OIDC_MIN_RSA_BITS,
          label: 'OIDC primary signing key',
          enforce: true,
        )
      end.to raise_error(RuntimeError, /RSA-3072.*ML-DSA/)
    end

    it 'does not treat the checked-in OIDC example as a production key' do
      example = AppArtifacts.store.oidc_primary_private_key

      expect(example.n.num_bits).to be < described_class::OIDC_MIN_RSA_BITS
      expect do
        described_class.enforce_rsa!(
          example,
          minimum_bits: described_class::OIDC_MIN_RSA_BITS,
          label: 'OIDC primary signing key',
          enforce: false,
        )
      end.not_to raise_error
    end
  end

  describe 'stopgaps' do
    it 'keeps OIDC on RS256 and Attempts on ES384' do
      expect(described_class::OIDC_SIGNING_ALGORITHM).to eq('RS256')
      expect(described_class::OIDC_VERIFICATION_ALGORITHMS).to eq(%w[RS256])
      expect(described_class::ATTEMPTS_SIGNING_ALGORITHM).to eq('ES384')
      expect(described_class::ATTEMPTS_CURVE).to eq('secp384r1')
      expect(described_class::SAML_MIN_RSA_BITS).to eq(3072)
    end
  end
end
