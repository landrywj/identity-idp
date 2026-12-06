require 'rails_helper'

RSpec.describe PartnerCrypto do
  let(:rsa_2048) { OpenSSL::PKey::RSA.new(2048) }
  let(:rsa_3072) { OpenSSL::PKey::RSA.new(3072) }

  describe '.enforce_transport_key!' do
    it 'accepts a deployed RSA-3072 key' do
      expect do
        described_class.enforce_transport_key!(
          rsa_3072,
          label: 'Attempts API encryption key',
          enforce: true,
        )
      end.not_to raise_error
    end

    it 'rejects a deployed RSA-2048 key' do
      expect do
        described_class.enforce_transport_key!(
          rsa_2048,
          label: 'Attempts API encryption key',
          enforce: true,
        )
      end.to raise_error(RuntimeError, /RSA-3072.*ML-KEM/)
    end

    it 'leaves the checked-in example keys alone outside a datacenter' do
      expect do
        described_class.enforce_transport_key!(
          rsa_2048,
          label: 'Attempts API encryption key',
          enforce: false,
        )
      end.not_to raise_error
    end
  end

  describe '.decrypt' do
    let(:key) { OpenSSL::PKey::RSA.new(2048) }

    it 'reads a payload written with SHA-1 RSA-OAEP' do
      token = JWE.encrypt('stored-event', key.public_key, alg: 'RSA-OAEP', enc: 'A256GCM')

      expect(described_class.decrypt(token, key)).to eq('stored-event')
    end

    it 'reads a payload written with RSA-OAEP-256' do
      token = JWE.encrypt('new-event', key.public_key, alg: 'RSA-OAEP-256', enc: 'A256GCM')

      expect(described_class.decrypt(token, key)).to eq('new-event')
    end

    it 'refuses RSA1_5' do
      token = JWE.encrypt('payload', key.public_key, alg: 'RSA1_5', enc: 'A256GCM')

      expect do
        described_class.decrypt(token, key)
      end.to raise_error(JWE::DecodeError, /RSA1_5/)
    end
  end

  describe 'stopgaps' do
    it 'keeps RS256 beside ES384 and encrypts with RSA-OAEP-256' do
      expect(described_class::SIGNATURE_ALGORITHMS).to eq(%w[RS256 ES384])
      expect(described_class::DPOP_ALGORITHMS).to eq(%w[ES256 RS256 ES384])
      expect(described_class::EC_CURVE).to eq('secp384r1')
      expect(described_class::JWE_ALG).to eq('RSA-OAEP-256')
      expect(described_class::JWE_DECRYPT_ALGS).to eq(%w[RSA-OAEP-256 RSA-OAEP])
      expect(described_class::RSA_MIN_BITS).to eq(3072)
    end
  end
end
