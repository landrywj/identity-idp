#########################################################################
# This is a "production-ready" image build for the IDP that is suitable
# for deployment.
# This is a multi-stage build.  This stage just builds and downloads
# gems and NPM stuff and large files.  We have it so that we can
# avoid having build-essential and the large-files token be in the
# main image.
#########################################################################
FROM public.ecr.aws/docker/library/ruby:3.4.10-slim-trixie as builder

# Set environment variables
ENV RAILS_ROOT /app
ENV RAILS_ENV production
ENV NODE_ENV production
ENV RAILS_LOG_TO_STDOUT true
ENV RAILS_LOG_LEVEL debug
ENV BUNDLE_PATH /app/vendor/bundle
ENV NODE_VERSION 22.18.0
ENV BUNDLER_VERSION 2.6.9

# Install dependencies
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
    openssh-client \
    git-core \
    build-essential \
    git-lfs \
    curl \
    gnupg \
    zlib1g-dev \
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
    xz-utils \
    unzip && \
    rm -rf /var/lib/apt/lists/*

# Prove this image's OpenSSH can negotiate mlkem768x25519-sha256 and still
# fall back to classical curve25519-sha256. openssh-server is installed only
# for that proof. trixie's openssh-client already implements the hybrid name.
COPY scripts/prove-ssh-hybrid-kex /usr/local/bin/prove-ssh-hybrid-kex
RUN chmod 755 /usr/local/bin/prove-ssh-hybrid-kex \
 && printf '%s\n' '#!/bin/sh' 'exit 101' > /usr/sbin/policy-rc.d \
 && chmod 755 /usr/sbin/policy-rc.d \
 && apt-get update -qq \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server \
 && /usr/local/bin/prove-ssh-hybrid-kex \
 && DEBIAN_FRONTEND=noninteractive apt-get purge -y openssh-server \
 && DEBIAN_FRONTEND=noninteractive apt-get autoremove -y \
 && rm -rf /var/lib/apt/lists/* \
 && rm -f /usr/sbin/policy-rc.d /etc/ssh/ssh_host_* \
 && ssh -Q kex | grep -qx 'mlkem768x25519-sha256'

# Client OpenSSL policy, including libpq. Puma's listener policy is the
# shared library compiled below. The listener leaf is ML-DSA-65.
COPY dockerfiles/openssl-hybrid-groups.cnf /etc/ssl/openssl-hybrid-groups.cnf
RUN grep -q '^Groups = \*X25519MLKEM768/' /etc/ssl/openssl.cnf \
 || cat /etc/ssl/openssl-hybrid-groups.cnf >> /etc/ssl/openssl.cnf

# Puma-only TLS 1.3 hybrid policy. The runtime image has no compiler.
COPY dockerfiles/puma_tls_policy.c /tmp/puma_tls_policy.c
COPY dockerfiles/puma_http11_stub.c /tmp/puma_http11_stub.c
COPY dockerfiles/puma_tls_policy_probe.c /tmp/puma_tls_policy_probe.c
RUN gcc -shared -fPIC -O2 -o /usr/local/lib/puma_tls_policy.so /tmp/puma_tls_policy.c -ldl -lssl -lcrypto -pthread \
 && gcc -shared -fPIC -O2 -o /usr/local/lib/puma_http11_stub.so /tmp/puma_http11_stub.c -lssl -lcrypto \
 && gcc -O2 -o /usr/local/bin/puma-tls-policy-probe /tmp/puma_tls_policy_probe.c -ldl -lssl -lcrypto \
 && rm -f /tmp/puma_tls_policy.c /tmp/puma_http11_stub.c /tmp/puma_tls_policy_probe.c

# get the large files
WORKDIR /
ARG LARGE_FILES_USER
ARG LARGE_FILES_TOKEN
RUN git clone --depth 1 https://$LARGE_FILES_USER:$LARGE_FILES_TOKEN@gitlab.login.gov/lg-public/idp-large-files.git

# Set the working directory
WORKDIR $RAILS_ROOT

# Install Node
RUN curl -fsSLO --compressed "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-x64.tar.xz" \
  && tar -xJf "node-v$NODE_VERSION-linux-x64.tar.xz" -C /usr/local --strip-components=1 --no-same-owner \
  && rm "node-v$NODE_VERSION-linux-x64.tar.xz" \
  && ln -s /usr/local/bin/node /usr/local/bin/nodejsv

# bundle install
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
COPY ./package.json ./package.json
COPY ./package-lock.json ./package-lock.json
# Workspace packages are installed by NPM via symlink to the original source, and need to be present
COPY ./app/javascript/packages ./app/javascript/packages
RUN npm ci --omit=dev --cache .npm-cache

# Add the application code
COPY ./lib ./lib
COPY ./app ./app
COPY ./config ./config
COPY ./config.ru ./config.ru
COPY ./db ./db
COPY ./deploy ./deploy
COPY ./bin ./bin
COPY ./public ./public
COPY ./scripts ./scripts
COPY ./spec ./spec
COPY ./Rakefile ./Rakefile
COPY ./Makefile ./Makefile
COPY ./babel.config.js ./babel.config.js
COPY ./webpack.config.js ./webpack.config.js
COPY ./.browserslistrc ./.browserslistrc

# Copy keys
COPY keys.example $RAILS_ROOT/keys

# Copy robots.txt
COPY public/ban-robots.txt $RAILS_ROOT/public/robots.txt

# Copy application.yml.default to application.yml
COPY ./config/application.yml.default.k8s_deploy $RAILS_ROOT/config/application.yml

# Precompile assets
RUN bundle exec rake assets:precompile && rm -r node_modules/ && rm -r .npm-cache/

# get service_providers.yml and related files
# Prefer mlkem768x25519-sha256. The leading caret keeps classical KEX.
# SERVICE_PROVIDERS_KEY is an injected build secret, not a key in this
# repo. Debian trixie OpenSSH 10.0 has no ML-DSA key type. Later OpenSSH
# builds only add the composite ssh-mldsa44-ed25519, which includes
# Ed25519 and is not the type to supply. The private key must be ECDSA
# P-384 (ssh-keygen -t ecdsa -b 384), algorithm ecdsa-sha2-nistp384.
# Register that public key with the config repo. Do not commit a key.
ARG SERVICE_PROVIDERS_KEY
RUN echo "$SERVICE_PROVIDERS_KEY" > private_key_file ; chmod 600 private_key_file
RUN GIT_SSH_COMMAND='ssh -i private_key_file -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new -o KexAlgorithms=^mlkem768x25519-sha256' git clone --depth 1 git@github.com:18F/identity-idp-config.git
RUN mkdir -p $RAILS_ROOT/config/ $RAILS_ROOT/public/assets/images
RUN cp identity-idp-config/*.yml $RAILS_ROOT/config/
RUN cp -rp identity-idp-config/certs $RAILS_ROOT/
RUN cp -rp identity-idp-config/public/assets/images/sp-logos $RAILS_ROOT/public/assets/images/

# set up deploy.json
ARG ARG_CI_COMMIT_BRANCH="branch_placeholder"
ARG ARG_CI_COMMIT_SHA="sha_placeholder"
RUN mkdir -p $RAILS_ROOT/public/api/
RUN echo "{\"branch\":\"$ARG_CI_COMMIT_BRANCH\",\"git_sha\":\"$ARG_CI_COMMIT_SHA\"}" > $RAILS_ROOT/public/api/deploy.json

# Download RDS Combined CA Bundle
RUN mkdir -p /usr/local/share/aws \
  && curl https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem > /usr/local/share/aws/rds-combined-ca-bundle.pem  \
  && chmod 644 /usr/local/share/aws/rds-combined-ca-bundle.pem

# Self-signed ML-DSA-65 leaf. Puma loads it with
# SSL_CTX_use_certificate_file on OpenSSL 3.5, which presents it on
# TLS 1.3. ML-DSA is not a TLS 1.2 signature algorithm.
RUN openssl req -x509 -nodes -newkey ML-DSA-65 -days 1825 \
    -keyout $RAILS_ROOT/keys/localhost.key \
    -out $RAILS_ROOT/keys/localhost.crt \
    -subj "/C=US/ST=Fake/L=Fakerton/O=Dis/CN=localhost" && \
    chmod 644 $RAILS_ROOT/keys/localhost.key $RAILS_ROOT/keys/localhost.crt

#########################################################################
# This is the main image.
#########################################################################
FROM public.ecr.aws/docker/library/ruby:3.4.10-slim-trixie as main

# Set environment variables
ENV RAILS_ROOT /app
ENV RAILS_ENV production
ENV NODE_ENV production
ENV RAILS_SERVE_STATIC_FILES true
ENV RAILS_LOG_TO_STDOUT true
ENV RAILS_LOG_LEVEL debug
ENV BUNDLE_PATH /app/vendor/bundle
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
ENV REMOTE_ADDRESS_HEADER X-Forwarded-For

# Install dependencies
RUN apt-get update -qq && \
    apt-get install -y --no-install-recommends \
    openssh-client \
    git-core \
    curl \
    zlib1g-dev \
    'libssl3t64=3.5.9-1~deb13u1' \
    'libssl-dev=3.5.9-1~deb13u1' \
    'openssl=3.5.9-1~deb13u1' \
    libreadline-dev \
    libyaml-dev \
    libxml2-dev \
    libxslt1-dev \
    libcurl4-openssl-dev \
    libffi-dev \
    libpq-dev \
    unzip && \
    rm -rf /var/lib/apt/lists/*

# Same hybrid group policy as the builder stage. system_default stays
# broad enough for libpq. Puma's listener uses puma_tls_policy.so.
COPY dockerfiles/openssl-hybrid-groups.cnf /etc/ssl/openssl-hybrid-groups.cnf
COPY scripts/prove-tls-hybrid-handshake /usr/local/bin/prove-tls-hybrid-handshake
COPY --from=builder /usr/local/lib/puma_tls_policy.so /usr/local/lib/puma_tls_policy.so
COPY --from=builder /usr/local/lib/puma_http11_stub.so /usr/local/lib/puma_http11_stub.so
COPY --from=builder /usr/local/bin/puma-tls-policy-probe /usr/local/bin/puma-tls-policy-probe
RUN grep -q '^Groups = \*X25519MLKEM768/' /etc/ssl/openssl.cnf \
 || cat /etc/ssl/openssl-hybrid-groups.cnf >> /etc/ssl/openssl.cnf \
 && chmod 755 /usr/local/bin/prove-tls-hybrid-handshake \
      /usr/local/bin/puma-tls-policy-probe \
      /usr/local/lib/puma_tls_policy.so \
      /usr/local/lib/puma_http11_stub.so

# get RDS combined CA bundle
COPY --from=builder /usr/local/share/aws/rds-combined-ca-bundle.pem /usr/local/share/aws/rds-combined-ca-bundle.pem

# Create a new user and set up the working directory
RUN addgroup --gid 1000 app && \
    adduser --uid 1000 --gid 1000 --disabled-password --gecos "" app && \
    mkdir -p $RAILS_ROOT && \
    mkdir -p $RAILS_ROOT/tmp/pids && \
    mkdir -p $RAILS_ROOT/log

# Setup timezone data
ENV TZ=Etc/UTC
RUN ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone

# Create the working directory
WORKDIR $RAILS_ROOT

# set bundler up
RUN bundle config build.nokogiri --use-system-libraries
RUN bundle config set --local deployment 'true'
RUN bundle config set --local path $BUNDLE_PATH
RUN bundle config set --local without 'deploy development doc test'

# Copy big files
RUN mkdir -p $RAILS_ROOT/geo_data && chmod 755 $RAILS_ROOT/geo_data
RUN mkdir -p $RAILS_ROOT/pwned_passwords && chmod 755 $RAILS_ROOT/pwned_passwords
COPY --from=builder /idp-large-files/GeoIP2-City.mmdb $RAILS_ROOT/geo_data/
COPY --from=builder /idp-large-files/GeoLite2-City.mmdb $RAILS_ROOT/geo_data/
COPY --from=builder /idp-large-files/pwned-passwords.txt $RAILS_ROOT/pwned_passwords/pwned_passwords.txt

# copy in all the stuff from the builder image
COPY --from=builder $RAILS_ROOT $RAILS_ROOT

# copy keys in
COPY --from=builder $RAILS_ROOT/keys/localhost.key $RAILS_ROOT/keys/
COPY --from=builder $RAILS_ROOT/keys/localhost.crt $RAILS_ROOT/keys/

# System OpenSSL still completes TLS 1.2 ECDHE. The Puma probe requires
# TLS 1.3 and X25519MLKEM768, and rejects TLS 1.2 DHE and classical X25519.
ENV LD_PRELOAD=/usr/local/lib/puma_tls_policy.so
RUN /usr/local/bin/prove-tls-hybrid-handshake s_server \
      /app/keys/localhost.crt /app/keys/localhost.key 'OpenSSL 3.5.9'

# make everything the proper perms after everything is initialized
RUN chown -R app:app $RAILS_ROOT/tmp && \
    chown -R app:app $RAILS_ROOT/log && \
    find $RAILS_ROOT -type d | xargs -d '\n' chmod 755

# get rid of suid/sgid binaries
RUN find / -perm /4000 -type f | xargs chmod u-s
RUN find / -perm /2000 -type f | xargs chmod g-s

# Expose the port the app runs on
EXPOSE 3000

# Set user
USER app

# Start the application. Puma's groups and TLS 1.3 floor come from
# puma_tls_policy.so plus the puma_server section of openssl.cnf.
CMD ["bundle", "exec", "puma", "-b", "ssl://0.0.0.0:3000?key=/app/keys/localhost.key&cert=/app/keys/localhost.crt"]

