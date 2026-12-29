# rust-identity-service

This service provides login session capabilities and authenticated proxying to
implement a _Backend for Frontend_ pattern.

## Features

- Authentication
  - Login through OpenID connect (e.g. [Keycloak](https://keycloak.org))
  - Store JWT in server side session
  - Provide session to a frontend through a http-only cookie
- API proxy
  - Proxy requests to a backend
  - Attach JWT to proxied requests
  - Protect proxy requests with CSRF token
  - Match request path to select different proxy targets
- File serving
  - Serve files from a local directory
  - Serve each directory with an index.html as a single page app

## Backchannel logout (Keycloak)

When a Keycloak session ends without going through this service's front-channel
logout (logout at Keycloak or in the Account Console, or an admin ending the
session from the Admin Console/API), Keycloak POSTs a signed logout token
directly to this service's backchannel logout endpoint — no browser involved —
and the matching server-side session(s) in Redis are deleted.

Register `POST /auth/backchannel-logout` as the client's **Backchannel logout
URL** in Keycloak (with **Backchannel logout session required** enabled and
**Front channel logout** disabled), and make sure the URL is reachable from
the Keycloak server itself. In `dev_realm.json` it is
`http://ridser:3000/auth/backchannel-logout`; production deployments must
substitute their own externally reachable URL.

## Configuration parameters

`RIDSER_DANGER_ACCEPT_INVALID_CERTS`: Accept any certificate when conneting to the identity provider.

## Reexport keycloak realm

1. Enter running keycloak container:
   ```bash
   docker exec -it rust-identity-service_devcontainer-keycloak-1 /bin/bash
   ```
2. Export realm
   ```bash
   cd /opt/keycloak/
   ./bin/kc.sh export --file /tmp/multcorp.json --realm multcorp --users same_file
   exit
   ```
3. Copy export file from container to local filesystem
   ```bash
   docker cp rust-identity-service_devcontainer-keycloak-1:/tmp/multcorp.json dev_realm.json
   ```

## Development

You can use VSCode with devcontainer extension, or run the containers yourself:

1. `docker compose -f .devcontainer/docker-compose.yml -f .devcontainer/docker-compose.e2e.yml up -d`
2. `docker compose -f .devcontainer/docker-compose.yml -f .devcontainer/docker-compose.e2e.yml exec -u ${UID}:${GID} -it ridser /bin/bash`
3. `rustup update stable`
4. `cd /workspace`
5. `export RUST_LOG=ridser=debug,info`

## Testing

1. Install npm dependencies in the `tests` directory
2. Run `npx playwright test`
