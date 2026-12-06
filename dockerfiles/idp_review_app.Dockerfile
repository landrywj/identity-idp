FROM ruby:3.4.10-slim-trixie

# Set environment variables
ENV RAILS_ROOT /app
ENV RAILS_ENV production
ENV NODE_ENV production
ENV RAILS_SERVE_STATIC_FILES true
ENV RAILS_LOG_TO_STDOUT true
ENV LOGIN_CONFIG_FILE $RAILS_ROOT/tmp/application.yml
ENV RAILS_LOG_LEVEL debug
ENV BUNDLE_PATH /usr/local/bundle
ENV NODE_VERSION 22.11.0
ENV BUNDLER_VERSION 2.6.3
ENV POSTGRES_SSLMODE prefer
ENV POSTGRES_NAME idp
ENV POSTGRES_HOST postgres
ENV POSTGRES_USERNAME postgres
ENV POSTGRES_PASSWORD postgres
ENV POSTGRES_WORKER_SSLMODE prefer
ENV POSTGRES_WORKER_NAME idp-worker-jobs
ENV POSTGRES_WORKER_HOST postgres-worker
ENV POSTGRES_WORKER_USERNAME postgres
ENV POSTGRES_WORKER_PASSWORD postgres
ENV REDIS_IRS_ATTEMPTS_API_URL redis://redis:6379/2
ENV REDIS_THROTTLE_URL redis://redis:6379/1
ENV REDIS_URL redis://redis:6379
ENV ASSET_HOST http://localhost:3000
ENV DOMAIN_NAME localhost:3000
ENV PIV_CAC_SERVICE_URL https://localhost:8443/
ENV PIV_CAC_VERIFY_TOKEN_URL https://localhost:8443/

# Install dependencies
RUN apt-get update && \
    apt-get install -y \
    git-core \
    curl \
    zlib1g-dev \
    build-essential \
    'libssl3t64=3.5.9-1~deb13u1' \
    'libssl-dev=3.5.9-1~deb13u1' \
    'openssl=3.5.9-1~deb13u1' \
    libreadline-dev \
    libyaml-dev \
    libsqlite3-dev \
    sqlite3 \
    libxml2-dev \
    libxslt1-dev \
    libcurl4-openssl-dev \
    libffi-dev \
    libpq-dev \
    unzip && \
    rm -rf /var/lib/apt/lists/*

# system_default stays broad enough for libpq. Puma's listener uses
# puma_tls_policy.so. The listener leaf is ML-DSA-65.
COPY dockerfiles/openssl-hybrid-groups.cnf /etc/ssl/openssl-hybrid-groups.cnf
COPY scripts/prove-tls-hybrid-handshake /usr/local/bin/prove-tls-hybrid-handshake
COPY dockerfiles/puma_tls_policy.c /tmp/puma_tls_policy.c
COPY dockerfiles/puma_http11_stub.c /tmp/puma_http11_stub.c
COPY dockerfiles/puma_tls_policy_probe.c /tmp/puma_tls_policy_probe.c
RUN grep -q '^Groups = \*X25519MLKEM768/' /etc/ssl/openssl.cnf \
 || cat /etc/ssl/openssl-hybrid-groups.cnf >> /etc/ssl/openssl.cnf \
 && gcc -shared -fPIC -O2 -o /usr/local/lib/puma_tls_policy.so /tmp/puma_tls_policy.c -ldl -lssl -lcrypto -pthread \
 && gcc -shared -fPIC -O2 -o /usr/local/lib/puma_http11_stub.so /tmp/puma_http11_stub.c -lssl -lcrypto \
 && gcc -O2 -o /usr/local/bin/puma-tls-policy-probe /tmp/puma_tls_policy_probe.c -ldl -lssl -lcrypto \
 && chmod 755 /usr/local/bin/prove-tls-hybrid-handshake \
      /usr/local/bin/puma-tls-policy-probe \
      /usr/local/lib/puma_tls_policy.so \
      /usr/local/lib/puma_http11_stub.so \
 && rm -f /tmp/puma_tls_policy.c /tmp/puma_http11_stub.c /tmp/puma_tls_policy_probe.c

RUN curl -fsSLO --compressed "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-x64.tar.xz" \
  && tar -xJf "node-v$NODE_VERSION-linux-x64.tar.xz" -C /usr/local --strip-components=1 --no-same-owner \
  && rm "node-v$NODE_VERSION-linux-x64.tar.xz" \
  && ln -s /usr/local/bin/node /usr/local/bin/nodejsv

# Download RDS Combined CA Bundle
RUN mkdir -p /usr/local/share/aws \
  && curl https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem > /usr/local/share/aws/rds-combined-ca-bundle.pem \
  && chmod 644 /usr/local/share/aws/rds-combined-ca-bundle.pem

# Create a new user and set up the working directory
RUN addgroup --gid 1000 app && \
    adduser --uid 1000 --gid 1000 --disabled-password --gecos "" app && \
    mkdir -p $RAILS_ROOT && \
    mkdir -p $BUNDLE_PATH && \
    mkdir -p $RAILS_ROOT/tmp/pids && \
    chown -R app:app $RAILS_ROOT && \
    chown -R app:app $BUNDLE_PATH

# Setup timezone data
ENV TZ=Etc/UTC
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

# Create the working directory
WORKDIR $RAILS_ROOT

# Set user
USER app

COPY .ruby-version $RAILS_ROOT/.ruby-version
COPY Gemfile $RAILS_ROOT/Gemfile
COPY Gemfile.lock $RAILS_ROOT/Gemfile.lock

RUN bundle config build.nokogiri --use-system-libraries
RUN bundle config set --local deployment 'true'
RUN bundle config set --local path $BUNDLE_PATH
RUN bundle config set --local without 'deploy development doc test'
RUN bundle install --jobs $(nproc)
RUN bundle binstubs --all

# NPM install
COPY --chown=app:app ./package.json ./package.json
COPY --chown=app:app ./package-lock.json ./package-lock.json
# Workspace packages are installed by NPM via symlink to the original source, and need to be present
COPY --chown=app:app ./app/javascript/packages ./app/javascript/packages
RUN npm ci --omit=dev --cache .npm-cache

# Add the application code
COPY --chown=app:app ./lib ./lib
COPY --chown=app:app ./app ./app
COPY --chown=app:app ./config ./config
COPY --chown=app:app ./config.ru ./config.ru
COPY --chown=app:app ./db ./db
COPY --chown=app:app ./deploy ./deploy
COPY --chown=app:app ./bin ./bin
COPY --chown=app:app ./public ./public
COPY --chown=app:app ./scripts ./scripts
COPY --chown=app:app ./spec ./spec
COPY --chown=app:app ./Rakefile ./Rakefile
COPY --chown=app:app ./Makefile ./Makefile
COPY --chown=app:app ./babel.config.js ./babel.config.js
COPY --chown=app:app ./webpack.config.js ./webpack.config.js
COPY --chown=app:app ./.browserslistrc ./.browserslistrc

# Copy keys
COPY --chown=app:app keys.example $RAILS_ROOT/keys

# Copy pwned_passwords.txt
COPY --chown=app:app pwned_passwords/pwned_passwords.txt.sample $RAILS_ROOT/pwned_passwords/pwned_passwords.txt

# Copy robots.txt
COPY --chown=app:app public/ban-robots.txt $RAILS_ROOT/public/robots.txt

# Copy application.yml.default to application.yml
# This is actually overridden in k8s-land, so we probably don't even need this.
COPY --chown=app:app ./config/application.yml.default $RAILS_ROOT/config/application.yml

# Setup config files
COPY --chown=app:app config/agencies.localdev.yml $RAILS_ROOT/config/agencies.yml
COPY --chown=app:app config/iaa_gtcs.localdev.yml $RAILS_ROOT/config/iaa_gtcs.yml
COPY --chown=app:app config/iaa_orders.localdev.yml $RAILS_ROOT/config/iaa_orders.yml
COPY --chown=app:app config/iaa_statuses.localdev.yml $RAILS_ROOT/config/iaa_statuses.yml
COPY --chown=app:app config/integration_statuses.localdev.yml $RAILS_ROOT/config/integration_statuses.yml
COPY --chown=app:app config/integrations.localdev.yml $RAILS_ROOT/config/integrations.yml
COPY --chown=app:app config/partner_account_statuses.localdev.yml $RAILS_ROOT/config/partner_account_statuses.yml
COPY --chown=app:app config/partner_accounts.localdev.yml $RAILS_ROOT/config/partner_accounts.yml
COPY --chown=app:app certs.example $RAILS_ROOT/certs
COPY --chown=app:app config/service_providers.localdev.yml $RAILS_ROOT/config/service_providers.yml

# Precompile assets
RUN bundle exec rake assets:precompile

ARG ARG_CI_COMMIT_BRANCH="branch_placeholder"
ARG ARG_CI_COMMIT_SHA="sha_placeholder"
RUN mkdir -p $RAILS_ROOT/public/api/
RUN echo "{\"branch\":\"$ARG_CI_COMMIT_BRANCH\",\"git_sha\":\"$ARG_CI_COMMIT_SHA\"}" > $RAILS_ROOT/public/api/deploy.json

# Self-signed ML-DSA-65 leaf. Puma loads it with
# SSL_CTX_use_certificate_file on OpenSSL 3.5, which presents it on
# TLS 1.3. ML-DSA is not a TLS 1.2 signature algorithm.
RUN openssl req -x509 -nodes -newkey ML-DSA-65 -days 1825 \
    -keyout $RAILS_ROOT/keys/localhost.key \
    -out $RAILS_ROOT/keys/localhost.crt \
    -subj "/C=US/ST=Fake/L=Fakerton/O=Dis/CN=localhost"

# System OpenSSL still completes TLS 1.2 ECDHE. The Puma probe requires
# TLS 1.3 and X25519MLKEM768, and rejects TLS 1.2 DHE and classical X25519.
ENV LD_PRELOAD=/usr/local/lib/puma_tls_policy.so
RUN /usr/local/bin/prove-tls-hybrid-handshake s_server \
      /app/keys/localhost.crt /app/keys/localhost.key 'OpenSSL 3.5.9'

# Expose the port the app runs on
EXPOSE 3000

# Start the application. Puma's groups and TLS 1.3 floor come from
# puma_tls_policy.so plus the puma_server section of openssl.cnf.
# CMD ["bundle", "exec", "rails", "server", "-b", "0.0.0.0"]
CMD ["bundle", "exec", "puma", "-b", "ssl://0.0.0.0:3000?key=/app/keys/localhost.key&cert=/app/keys/localhost.crt"]
