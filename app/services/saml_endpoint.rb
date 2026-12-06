# frozen_string_literal: true

class SamlEndpoint
  SAML_YEARS = IdentityConfig.store.saml_endpoint_configs.map do |config|
    config.fetch(:suffix).to_s
  end.uniq.sort.freeze

  attr_reader :year

  def initialize(year)
    @year = year
  end

  def self.valid_year?(year)
    SAML_YEARS.include?(year)
  end

  def self.suffixes
    SAML_YEARS
  end

  def self.build_saml_keys_by_year
    SAML_YEARS.each_with_object({}) do |year, map|
      map[year] = load_saml_private_key(year)
    end
  end

  # The newest suffix signs new assertions and must be RSA-3072 when the
  # key is a deployed artifact. Older suffixes may stay smaller so their
  # certificates remain in metadata until those assertions expire.
  def self.load_saml_private_key(year)
    config = IdentityConfig.store.saml_endpoint_configs.find do |endpoint|
      endpoint[:suffix] == year
    end
    key = parse_saml_private_key(year, config)
    return key unless year == SAML_YEARS.last

    IdpSignatures.enforce_rsa!(
      key,
      minimum_bits: IdpSignatures::SAML_MIN_RSA_BITS,
      label: "SAML signing key #{year}",
    )
    key
  end

  def self.parse_saml_private_key(year, config)
    key_contents = begin
      AppArtifacts.store["saml_#{year}_key"]
    rescue NameError
      raise "No SAML private key for suffix #{year}"
    end

    OpenSSL::PKey::RSA.new(key_contents, config.fetch(:secret_key_passphrase))
  rescue OpenSSL::PKey::RSAError
    raise "SAML key or passphrase for #{year} is invalid"
  end

  def self.build_saml_certs_by_year
    SAML_YEARS.each_with_object({}) do |year, map|
      x509_cert =
        begin
          cert_string = AppArtifacts.store["saml_#{year}_cert"]
          # Validate string value can be parsed to X509, but store string
          OpenSSL::X509::Certificate.new(cert_string)
          cert_string
        rescue NameError
          raise "No SAML certificate for suffix #{year}"
        rescue OpenSSL::X509::CertificateError
          raise "SAML certificate for #{year} is invalid"
        end
      map[year] = x509_cert
    end
  end

  def secret_key
    SAML_YEAR_SECRET_KEYS.fetch(year)
  rescue KeyError
    raise "No SAML private key for suffix #{year}"
  end

  def x509_certificate
    SAML_YEAR_CERTS.fetch(year)
  rescue KeyError
    raise "No SAML certificate for suffix #{year}"
  end

  def saml_metadata
    config = SamlIdp.config.dup
    config.single_service_post_location += year

    MetadataBuilder.new(
      config,
      x509_certificate,
      secret_key,
      extra_certificates: other_signing_certificates,
    )
  end

  # Certificates for every other configured year. An SP that fetched this
  # year's metadata can verify assertions signed by the previous key.
  def other_signing_certificates
    self.class::SAML_YEAR_CERTS.except(year).values
  end

  SAML_YEAR_CERTS = self.build_saml_certs_by_year.freeze

  SAML_YEAR_SECRET_KEYS = self.build_saml_keys_by_year.freeze

  # saml_idp embeds one certificate. Rotation publishes every configured
  # year's certificate in each metadata document, then signs that document.
  class MetadataBuilder < SamlIdp::MetadataBuilder
    def initialize(configurator, certificate, key, extra_certificates:)
      super(configurator, certificate, key)
      @extra_certificates = extra_certificates
    end

    private

    def build_key_descriptor(element)
      signing_certificates.each do |certificate|
        element.KeyDescriptor use: 'signing' do |key_descriptor|
          key_descriptor.KeyInfo xmlns: Saml::XML::Namespaces::SIGNATURE do |key_info|
            key_info.X509Data do |x509_data|
              x509_data.X509Certificate certificate
            end
          end
        end
      end
    end

    def signing_certificates
      extras = @extra_certificates.map { |certificate| strip_certificate(certificate) }
      [x509_certificate, *extras].uniq
    end

    def strip_certificate(certificate)
      certificate.to_s
        .gsub('-----BEGIN CERTIFICATE-----', '')
        .gsub('-----END CERTIFICATE-----', '')
        .delete("\n")
    end
  end
end
