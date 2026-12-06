# frozen_string_literal: true

module AttemptsApi
  class AttemptEvent
    attr_reader :jti, :iat, :event_type, :session_id, :occurred_at, :event_metadata, :language

    def initialize(
      event_type:,
      session_id:,
      occurred_at:,
      event_metadata:,
      jti: SecureRandom.uuid,
      iat: Time.zone.now.to_i
    )
      @jti = jti
      @iat = iat
      @event_type = event_type
      @session_id = session_id
      @occurred_at = occurred_at
      @event_metadata = event_metadata
    end

    def to_jwe(public_key:, issuer:)
      PartnerCrypto.enforce_transport_key!(public_key, label: 'Attempts API encryption key')
      jwk = JWT::JWK.new(public_key)

      JWE.encrypt(
        signed_payload(issuer:),
        public_key,
        typ: 'secevent+jwe',
        zip: 'DEF',
        alg: PartnerCrypto::JWE_ALG,
        enc: 'A256GCM',
        kid: jwk.kid,
      )
    end

    def self.from_jwe(jwe, private_key)
      decrypted_event = PartnerCrypto.decrypt(jwe, private_key)

      if IdentityConfig.store.attempts_api_signing_enabled
        keys, algorithms = SigningKey.verification_material
        parsed_event = JWT.decode(
          decrypted_event,
          keys,
          true,
          { algorithm: algorithms },
        ).first
      else
        parsed_event = JSON.parse(decrypted_event)
      end

      event_type = parsed_event['events'].keys.first.split('/').last
      event_data = parsed_event['events'].values.first
      jti = parsed_event['jti'].split(':').last
      AttemptEvent.new(
        jti: jti,
        iat: parsed_event['iat'],
        event_type: event_type,
        session_id: event_data['subject']['session_id'],
        occurred_at: Time.zone.at(event_data['occurred_at']),
        event_metadata: event_data.symbolize_keys.except(:subject, :occurred_at),
      )
    end

    def payload(issuer:)
      {
        jti: jti,
        iat: iat,
        iss: Rails.application.routes.url_helpers.root_url,
        aud: issuer,
        events: {
          long_event_type => event_data,
        },
      }
    end

    private

    def event_data
      {
        'subject' => {
          'subject_type' => 'session',
          'session_id' => session_id,
        },
        'occurred_at' => occurred_at.to_f,
      }.merge(event_metadata || {})
    end

    def signed_payload(issuer:)
      if IdentityConfig.store.attempts_api_signing_enabled
        JWT.encode(
          payload(issuer:),
          SigningKey.private_key,
          SigningKey::SIGNING_ALGORITHM,
        )
      else
        payload(issuer:).to_json
      end
    end

    def long_event_type
      dasherized_name = event_type.to_s.dasherize
      "https://schemas.login.gov/secevent/attempts-api/event-type/#{dasherized_name}"
    end

    module SigningKey
      class SigningKeyError < StandardError; end

      SIGNING_ALGORITHM = IdpSignatures::ATTEMPTS_SIGNING_ALGORITHM

      def self.private_key
        OpenSSL::PKey::EC.new(signing_key.private_to_pem)
      end

      def self.public_key
        OpenSSL::PKey::EC.new(signing_key.public_to_pem)
      end

      # Current P-384 key, then the previous P-256 key when one is configured.
      def self.verification_material
        keys = [public_key]
        algorithms = [SIGNING_ALGORITHM]
        legacy = legacy_key
        if legacy
          keys << OpenSSL::PKey::EC.new(legacy.public_to_pem)
          algorithms << IdpSignatures::ATTEMPTS_LEGACY_ALGORITHM
        end
        [keys, algorithms]
      end

      def self.signing_key
        key = read_ec_key(
          IdentityConfig.store.attempts_api_signing_key,
          'Attempts API signing key',
        )
        assert_curve!(
          key,
          [IdpSignatures::ATTEMPTS_CURVE],
          'Attempts API signing key',
          'NIST P-384 (ES384)',
        )
        key
      end

      def self.legacy_key
        pem = IdentityConfig.store.attempts_api_legacy_signing_key
        return nil if pem.blank?

        key = read_ec_key(pem, 'Attempts API legacy signing key')
        assert_curve!(
          key,
          IdpSignatures::ATTEMPTS_LEGACY_CURVES,
          'Attempts API legacy signing key',
          'P-256 (ES256)',
        )
        key
      end

      def self.read_ec_key(pem, label)
        raise SigningKeyError, "#{label} is not configured" if pem.blank?

        OpenSSL::PKey::EC.new(pem)
      rescue OpenSSL::PKey::ECError
        raise SigningKeyError, "#{label} is not an EC key"
      end

      def self.assert_curve!(key, curves, label, description)
        return if curves.include?(key.group.curve_name)

        raise SigningKeyError,
              "#{label} must be #{description} until jwt can verify ML-DSA; " \
              "got #{key.group.curve_name}"
      end

      private_class_method :read_ec_key, :assert_curve!
    end
  end
end
