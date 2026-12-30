# frozen_string_literal: true

# identity-pki checks the card. This process does not parse certificates.
# nginx limits client-certificate signature schemes to FIPS 201 / SP 800-78-5.
require 'piv_cac/check_config'
PivCac::CheckConfig.call
