FROM public.ecr.aws/docker/library/alpine:3.24

# Pin the TLS stack. Alpine 3.24 nginx 1.30 is linked to OpenSSL 3.5,
# which implements the X25519MLKEM768 hybrid group.
RUN apk upgrade --no-cache \
 && apk add --no-cache \
      jq \
      curl \
      nginx=1.30.8-r2 \
      nginx-mod-http-headers-more=1.30.8-r2 \
      openssl=3.5.10-r0 \
      libssl3=3.5.10-r0 \
      libcrypto3=3.5.10-r0 \
 && openssl version | grep -F 'OpenSSL 3.5.10' \
 && openssl list -tls-groups | grep -q X25519MLKEM768

COPY ./dockerfiles/update-ips.sh /update-ips.sh
COPY ./dockerfiles/nginx-prod.conf /etc/nginx/nginx.conf
COPY ./dockerfiles/status-map.conf /etc/nginx/
RUN /update-ips.sh

RUN mkdir -p /var/lib/nginx/tmp/client_body \
             /var/lib/nginx/tmp/proxy_temp \
             /var/lib/nginx/tmp/fastcgi_temp \
             /var/lib/nginx/tmp/uwsgi_temp \
             /var/lib/nginx/tmp/scgi_temp \
             /var/lib/nginx/logs && \
    chown -R 100:1000 /var/lib/nginx && \
    chmod -R 755 /var/lib/nginx

# Self-signed ML-DSA-65 leaf for the ALB listener. nginx 1.30.8 is built
# with OpenSSL 3.5, which presents this certificate on TLS 1.3. ML-DSA is
# not a TLS 1.2 signature algorithm.
RUN mkdir /keys
RUN openssl req -x509 -nodes -newkey ML-DSA-65 -days 1825 \
    -keyout /keys/localhost.key \
    -out /keys/localhost.crt \
    -subj "/C=US/ST=Fake/L=Fakerton/O=Dis/CN=localhost" && \
    chmod 644 /keys/localhost.key /keys/localhost.crt

COPY scripts/prove-tls-hybrid-handshake /usr/local/bin/prove-tls-hybrid-handshake
# nginx -t loads ssl_ecdh_curve. The handshake then proves the listener
# negotiates X25519MLKEM768 and rejects TLS 1.2 and classical X25519.
RUN chmod 755 /usr/local/bin/prove-tls-hybrid-handshake \
 && nginx -t \
 && (nginx & pid=$!; \
     status=0; \
     /usr/local/bin/prove-tls-hybrid-handshake connect 127.0.0.1 8443 'OpenSSL 3.5.10' || status=$?; \
     kill "$pid" || true; \
     exit "$status")

ENTRYPOINT ["/usr/sbin/nginx"]
