require 'rails_helper'

RSpec.describe 'PIV/CAC client certificates' do
  # SP 800-78-5 Table 2, through 2030. P-384 is first. PKCS #1 v1.5 and PSS
  # with SHA-256 and SHA-384 stay, as do P-256, because those are still
  # approved FIPS 201 card algorithms.
  let(:signature_algorithms) do
    %w[
      ecdsa_secp384r1_sha384
      ecdsa_secp256r1_sha256
      rsa_pss_rsae_sha384
      rsa_pss_rsae_sha256
      rsa_pkcs1_sha384
      rsa_pkcs1_sha256
    ]
  end

  it 'limits nginx client signatures to those schemes' do
    conf = Rails.root.join('dockerfiles/nginx-prod.conf').read
    directive = "ssl_conf_command ClientSignatureAlgorithms #{signature_algorithms.join(':')};"

    expect(conf).to include('ssl_verify_client optional_no_ca; # on;')
    expect(conf).to include(directive)
    expect(signature_algorithms.first).to eq('ecdsa_secp384r1_sha384')
    expect(directive).not_to include('sha1')
  end

  it 'does not parse card certificates in the IdP' do
    source = Rails.root.join('config/initializers/piv_cac_initializer.rb').read

    expect(source).to include('PivCac::CheckConfig.call')
    expect(source).not_to include('OpenSSL::X509')
    expect(source).not_to include('OpenSSL::ASN1')
  end
end
