# The lab's identity provider (auth/README.md): Keycloak 26.3, unchanged, with
# the lab's realm imported at start. It is the sign-in host of the labs that
# run with LAB_AUTH=sso, not a scan target: nothing is planted in it.
#
# No administrator is created (Keycloak then offers its "create an admin" page
# to local connections only), so the realm is what realm.json says and nothing
# else. start-dev: plain HTTP, an in-memory database, the host name taken from
# each request, so the issuer is whatever address the lab is reached at.
FROM quay.io/keycloak/keycloak:26.3@sha256:357829ec7c4693397533035092ad13b0644bcc95ded311f33a3738c4d9e9bdba
COPY realm.json /opt/keycloak/data/import/realm.json
ENV KC_HTTP_PORT=8080 \
    KC_HEALTH_ENABLED=false \
    KC_METRICS_ENABLED=false
EXPOSE 8080
ENTRYPOINT ["/opt/keycloak/bin/kc.sh", "start-dev", "--import-realm"]
