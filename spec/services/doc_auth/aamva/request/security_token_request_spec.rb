require 'rails_helper'
require 'rexml/document'
require 'rexml/xpath'

module SecurityTokenRequestSpecHelper
  def expect_xmldsig_signature(body, certificate)
    signed = Xmldsig::SignedDocument.new(body)
    signature = signed.signatures.first
    signature.instance_variable_set(:@errors, [])
    signature.references.each { |reference| reference.errors = [] }
    signature.send(:validate_digest_values)
    signature.send(:validate_signature_value, certificate)
    expect(signature.errors).to eq([])
  end
end

RSpec.describe DocAuth::Aamva::Request::SecurityTokenRequest do
  include SecurityTokenRequestSpecHelper
  let(:config) { AamvaFixtures.example_config }

  before do
    allow(Time).to receive(:now).and_return(Time.utc(2017))
    allow(SecureRandom).to receive(:base64)
      .with(32)
      .and_return('MDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDA=')
    allow(SecureRandom).to receive(:uuid)
      .at_least(:once)
      .and_return('12345678-abcd-efgh-ijkl-1234567890ab')
  end

  subject(:security_token_request) { described_class.new(config) }

  describe '#body' do
    it 'should be a signed request body' do
      document = REXML::Document.new(security_token_request.body)
      public_key = REXML::XPath.first(document, '//wsse:BinarySecurityToken')
      signature = REXML::XPath.first(document, '//ds:SignatureValue')
      key_identifier = REXML::XPath.first(document, '//wsse:KeyIdentifier')

      expect(public_key.text).to eq Base64.strict_encode64(AamvaFixtures.aamva_public_key.to_der)
      expect(key_identifier.text).to_not be_nil
      expect(key_identifier.text).to_not be_empty
      expect(signature.text).to_not be_nil
      expect(signature.text).to_not be_empty
      expect(REXML::XPath.first(document, '//ds:SignatureMethod')['Algorithm']).to eq(
        'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
      )
      expect(REXML::XPath.first(document, '//ds:DigestMethod')['Algorithm']).to eq(
        'http://www.w3.org/2001/04/xmlenc#sha256',
      )
      expect(AamvaFixtures.aamva_private_key.n.num_bits).to eq(3072)
      expect_xmldsig_signature(security_token_request.body, AamvaFixtures.aamva_public_key)

      body_without_sig = security_token_request.body
        .gsub(public_key.text, '')
        .gsub(signature.text, '')
        .gsub(key_identifier.text, '')

      expect(body_without_sig).to eq(AamvaFixtures.security_token_request)
    end
  end

  describe 'signature algorithm' do
    context 'when the setting is omitted' do
      let(:config) do
        DocAuth::Aamva::Proofer::Config.new(
          private_key: AamvaFixtures.example_config.private_key,
          public_key: AamvaFixtures.example_config.public_key,
          auth_url: AamvaFixtures.example_config.auth_url,
        )
      end

      it 'uses rsa-sha256' do
        document = REXML::Document.new(security_token_request.body)
        expect(REXML::XPath.first(document, '//ds:SignatureMethod')['Algorithm']).to eq(
          'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
        )
      end
    end

    context 'with rsa_sha1_compatibility' do
      let(:compatibility_key) { OpenSSL::PKey::RSA.new(2048) }
      let(:config) do
        DocAuth::Aamva::Proofer::Config.new(
          private_key: Base64.strict_encode64(compatibility_key.to_der),
          public_key: Base64.strict_encode64(
            AamvaFixtures.certificate_for(compatibility_key).to_der,
          ),
          auth_url: 'https://authentication-cert.example.com/Authentication/Authenticate.svc',
          security_token_signature: :rsa_sha1_compatibility,
        )
      end

      it 'signs with rsa-sha1 and does not require a 3072-bit key' do
        document = REXML::Document.new(security_token_request.body)

        expect(compatibility_key.n.num_bits).to eq(2048)
        expect(REXML::XPath.first(document, '//ds:SignatureMethod')['Algorithm']).to eq(
          'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
        )
        expect(REXML::XPath.first(document, '//ds:DigestMethod')['Algorithm']).to eq(
          'http://www.w3.org/2000/09/xmldsig#sha1',
        )
        expect_xmldsig_signature(
          security_token_request.body,
          OpenSSL::X509::Certificate.new(Base64.decode64(config.public_key)),
        )
      end
    end

    context 'when rsa_sha256 is configured with a shorter RSA key' do
      let(:short_key) { OpenSSL::PKey::RSA.new(2048) }
      let(:config) do
        DocAuth::Aamva::Proofer::Config.new(
          private_key: Base64.strict_encode64(short_key.to_der),
          public_key: Base64.strict_encode64(
            AamvaFixtures.certificate_for(short_key).to_der,
          ),
          auth_url: 'https://authentication-cert.example.com/Authentication/Authenticate.svc',
          security_token_signature: :rsa_sha256,
        )
      end

      it 'refuses to sign' do
        expect { security_token_request }.to raise_error(ArgumentError, /3072/)
      end
    end

    context 'with an unknown algorithm name' do
      let(:config) do
        DocAuth::Aamva::Proofer::Config.new(
          private_key: AamvaFixtures.example_config.private_key,
          public_key: AamvaFixtures.example_config.public_key,
          auth_url: AamvaFixtures.example_config.auth_url,
          security_token_signature: :ml_dsa,
        )
      end

      it 'does not invent a signature' do
        expect { security_token_request }.to raise_error(ArgumentError, /ml_dsa/)
      end
    end
  end

  describe '#headers' do
    it 'should return valid SOAP headers' do
      expect(security_token_request.headers).to eq(
        'SOAPAction' =>
          '"http://aamva.org/authentication/3.1.0/IAuthenticationService/Authenticate"',
        'Content-Type' => 'application/soap+xml;charset=UTF-8',
        'Content-Length' => security_token_request.body.length.to_s,
      )
    end
  end

  describe '#url' do
    it 'should be the AAMVA authentication url' do
      expect(security_token_request.url).to eq(
        'https://authentication-cert.example.com/Authentication/Authenticate.svc',
      )
    end
  end

  describe '#send' do
    context 'when the request is successful' do
      it 'returns a response object' do
        stub_request(:post, config.auth_url)
          .to_return(body: AamvaFixtures.security_token_response, status: 200)

        result = security_token_request.send

        expect(result.nonce).to eq('MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=')
      end
    end

    context 'when the request times out once' do
      it 'retries and tries again' do
        stub_request(:post, config.auth_url)
          .to_timeout
          .to_return(body: AamvaFixtures.security_token_response, status: 200)

        result = security_token_request.send

        expect(result.nonce).to eq('MTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTE=')
      end
    end

    # rubocop:disable Layout/LineLength
    context 'when the request times out a second time' do
      it 'raises an error' do
        stub_request(:post, config.auth_url)
          .to_timeout

        expect { security_token_request.send }.to raise_error(
          ::Proofing::TimeoutError,
          'AAMVA raised Faraday::ConnectionFailed waiting for security token response: execution expired',
        )
      end
    end
    # rubocop:enable Layout/LineLength

    context 'when the connection fails' do
      it 'raises an error' do
        stub_request(:post, config.auth_url)
          .to_raise(Faraday::ConnectionFailed.new('error'))

        expect { security_token_request.send }.to raise_error(
          ::Proofing::TimeoutError,
          'AAMVA raised Faraday::ConnectionFailed waiting for security token response: error',
        )
      end
    end
  end
end
