# frozen_string_literal: true

require 'erb'
require 'faraday'
require 'openssl'
require 'retries'
require 'securerandom'
require 'time'
require 'xmldsig'

module DocAuth
  module Aamva
    module Request
      class SecurityTokenRequest
        DEFAULT_AUTH_URL = 'https://authentication-cert.aamva.org/Authentication/Authenticate.svc'
        CONTENT_TYPE = 'application/soap+xml;charset=UTF-8'
        SOAP_ACTION =
          '"http://aamva.org/authentication/3.1.0/IAuthenticationService/Authenticate"'

        # xmldsig 0.7.0 is the latest release. It signs whatever RSA key it is
        # given by reading the SignatureMethod URI, and it has no ML-DSA
        # algorithm. Its reference digest parser implements SHA-1, SHA-256, and
        # SHA-512 only, so a SHA-384 DigestMethod would be labeled sha384 and
        # computed as SHA-256. rsa-sha256 with an RSA-3072 key is the stronger
        # path that library can actually sign. rsa_sha1_compatibility remains
        # for the live Authenticate.svc endpoint, which this client has only
        # ever called with rsa-sha1.
        RSA_SHA256 = :rsa_sha256
        RSA_SHA1_COMPATIBILITY = :rsa_sha1_compatibility
        DEFAULT_SECURITY_TOKEN_SIGNATURE = RSA_SHA256
        RSA_SHA256_MIN_BITS = 3072
        SIGNATURE_METHOD_ALGORITHMS = {
          RSA_SHA256 => 'http://www.w3.org/2001/04/xmldsig-more#rsa-sha256',
          RSA_SHA1_COMPATIBILITY => 'http://www.w3.org/2000/09/xmldsig#rsa-sha1',
        }.freeze
        DIGEST_METHOD_ALGORITHMS = {
          RSA_SHA256 => 'http://www.w3.org/2001/04/xmlenc#sha256',
          RSA_SHA1_COMPATIBILITY => 'http://www.w3.org/2000/09/xmldsig#sha1',
        }.freeze

        attr_reader :config, :body, :headers, :url

        def initialize(config)
          @config = config
          @url = auth_url
          @body = build_request_body
          @headers = build_request_headers
        end

        def nonce
          @nonce ||= SecureRandom.base64(32)
        end

        def send
          with_retries(max_tries: 2, rescue: [Faraday::TimeoutError, Faraday::ConnectionFailed]) do
            Response::SecurityTokenResponse.new(
              http_client.post(url, body, headers) do |req|
                req.options.context = { service_name: 'aamva_security_token' }
              end,
            )
          end
        rescue Faraday::TimeoutError, Faraday::ConnectionFailed => err
          message = "AAMVA raised #{err.class} waiting for security token response: #{err.message}"
          raise ::Proofing::TimeoutError, message
        end

        def auth_url
          config.auth_url || DEFAULT_AUTH_URL
        end

        private

        def http_client
          Faraday.new(request: { open_timeout: timeout, timeout: timeout }) do |faraday|
            faraday.request :instrumentation, name: 'request_metric.faraday'
            faraday.adapter :net_http
          end
        end

        def build_request_body
          renderer = ERB.new(request_body_template)
          xml = renderer.result(binding)
          xml = xml.gsub(/^\s+/, '').gsub(/\s+$/, '').delete("\n")
          document = Xmldsig::SignedDocument.new(xml)
          document.sign(signing_key).gsub("<?xml version=\"1.0\"?>\n", '')
        end

        def build_request_headers
          {
            'SOAPAction' => SOAP_ACTION,
            'Content-Type' => CONTENT_TYPE,
            'Content-Length' => body.length.to_s,
          }
        end

        def certificate
          @certificate = public_key.to_s.gsub(/\n?-----.+-----\n/, '')
        end

        def created_at
          @created_at ||= Time.zone.now.utc
        end

        def expires_at
          created_at + 300
        end

        # WS-Security 1.1 certificate thumbprint. AAMVA identifies the
        # signing certificate with this value. It is not the XML signature.
        def key_identifier
          @key_identifier ||=
            begin
              digest = OpenSSL::Digest::SHA1.digest(public_key.to_der)
              Base64.encode64(digest)
            end.strip
        end

        def message_timestamp_uuid
          @message_timestamp_uuid ||= SecureRandom.uuid
        end

        def message_to_uuid
          @message_to_uuid ||= SecureRandom.uuid
        end

        def private_key
          @private_key ||= OpenSSL::PKey::RSA.new(
            Base64.decode64(config.private_key),
          )
        end

        def signing_key
          key = private_key
          return key unless signature_algorithm == RSA_SHA256

          bits = key.n.num_bits
          return key if bits >= RSA_SHA256_MIN_BITS

          raise(
            ArgumentError,
            'AAMVA rsa_sha256 security tokens require an RSA key of at least ' \
            "#{RSA_SHA256_MIN_BITS} bits (got #{bits})",
          )
        end

        def signature_algorithm
          return @signature_algorithm if defined?(@signature_algorithm)

          raw = if config.respond_to?(:security_token_signature)
                  config.security_token_signature
                end
          @signature_algorithm = normalize_signature_algorithm(raw)
        end

        def normalize_signature_algorithm(raw)
          return DEFAULT_SECURITY_TOKEN_SIGNATURE if raw.nil? || raw == ''

          symbol = raw.to_sym
          return symbol if SIGNATURE_METHOD_ALGORITHMS.key?(symbol)

          raise ArgumentError, "Unknown AAMVA security token signature algorithm: #{raw}"
        end

        def signature_method_algorithm
          SIGNATURE_METHOD_ALGORITHMS.fetch(signature_algorithm)
        end

        def digest_method_algorithm
          DIGEST_METHOD_ALGORITHMS.fetch(signature_algorithm)
        end

        def public_key
          @public_key ||= OpenSSL::X509::Certificate.new(
            Base64.decode64(config.public_key),
          )
        end

        def reply_to_uuid
          @reply_to_uuid ||= SecureRandom.uuid
        end

        def request_body_template
          template_file_path = Rails.root.join(
            'app',
            'services',
            'doc_auth',
            'aamva',
            'request',
            'templates',
            'security_token.xml.erb',
          )
          File.read(template_file_path)
        end

        def uuid
          SecureRandom.uuid
        end

        def timeout
          (config.auth_request_timeout || 5).to_i
        end
      end
    end
  end
end
