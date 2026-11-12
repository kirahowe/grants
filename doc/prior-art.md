# Prior art and provider support

Surveyed on 2026-11-10, and added to since.

## How far to trust this

Three provider pages were read directly: Anthropic's workload identity
federation reference, OpenAI's federation guide, and Stripe's federation page.
In the tables below, rows marked "read" were read in full during the survey.
Rows marked "summary" come from search-result summaries and weren't checked
against the source, so treat them as leads to confirm.

A second pass on 2026-11-11 checked the providers and platforms that the
[use cases](use-cases.md) depend on. It read Anthropic's federation overview
and reference again, Fly's OpenID Connect page, GitHub's installation token
endpoint, and OpenRouter's key management page. Plaid, Cloudflare Workers,
and GitHub's device flow were checked only through search summaries.

A third pass on the same day tested many of the design's claims on the
owner's machine and read several products' source. [checks.md](checks.md)
has those results, and the rows below that it changed are marked "read" or
"tested" accordingly.

A fourth pass on 2026-11-12 followed Vercel's article about long-lived
keys. Vercel's documentation pages, AWS's page on OIDC providers, and
Microsoft's page on federated credentials came through whole, and their rows
are marked "read". The article itself and the OIDC UI pages reached the
survey as a tool's account of each page with short quotations, and not as
the page's own text. Their rows are marked "summary of the page". Google
Cloud's page was seen only through a search summary.

## What products do with a static upstream key

Nearly every product follows the same pattern. The real key stays outside the
workload, which holds a placeholder instead, and a proxy swaps in the real key
on requests to allowlisted hosts.

| Product | Where the real key lives | How the caller is identified | Routing | Scope it enforces | Checked |
| --- | --- | --- | --- | --- | --- |
| Fly Tokenizer | The client carries the key sealed to the proxy's public key. The proxy's private key is an environment variable | A shared bearer token, or the Fly machine | The client uses the proxy over plain HTTP | Allowed hosts | read |
| Tailscale Aperture | Aperture's config | Tailnet identity: user, device, or tags | A base URL per connector | Per connector, with no path rules | read |
| Infisical Agent Vault and Agent Proxy | A local encrypted store, or Infisical | A token per agent | HTTPS proxy with its own CA | Host rules. Its path matching compares a decoded path and forwards the raw one, and its wildcard crosses slashes. Infisical no longer recommends the open-source project | read |
| Secretive | The Secure Enclave, with each key's stored form kept as a keychain item in the app's access group | Any process that can reach its agent socket. It shows which app asked | An SSH agent | Per key: an optional fingerprint for each use, and a notification after each use | read |
| age-plugin-se | The Secure Enclave, with the key's stored form kept in a plain identity file | Any process that can read the file | A plugin the `age` command runs | Per key: none, a passcode, or a fingerprint | read |
| Claude Code sandbox credentials | The developer's machine, outside the sandbox | The sandbox session | A local proxy that terminates TLS | Hosts where the value is substituted | read |
| Claude Managed Agents vaults | Anthropic's control plane, write-only | Workspace and session | Substitution at egress | Allowed hosts, header or body | read |
| Deno Sandbox | The control plane | The sandbox | Substitution at egress | Hosts | read |
| Vercel Sandbox | A firewall on the host | The sandbox, through a CA per sandbox | TLS termination for configured domains | Path, method, query, and headers | read |
| E2B | Its egress proxy | The sandbox | Egress proxy | Exact host, with no method matchers | summary |
| Cloudflare Sandboxes and AI Gateway | An outbound Worker, or Secrets Store | The container, or a Cloudflare token | Interception, or a base URL | Whatever the Worker's code does | summary |
| Docker Sandboxes | The host | The sandbox | A proxy on the host | Named hosts | summary |
| Aembit, Keycard | The vendor's cloud | Attested workload identity | An edge proxy or sidecar | The vendor's policy engine | summary |
| Octo STS | A GitHub App key inside the service | An OIDC token, checked against a policy file in the target repository | The token is returned to the caller | The permissions the policy lists | summary |
| Vercel Connect | Vercel. For a connector Vercel manages, its OAuth client and the refresh tokens. For a customer's own, the client secret or the API key the customer supplied | The deployment's OIDC token, checked against the connector's links to projects and environments. Outside Vercel, a Vercel access token | The token is returned to the caller | The provider's scopes, resource indicators, and authorization details, passed through | read |

These products share three gaps:

- Scope is shallow. Most of them scope by host, and Vercel also matches path
  and method. Aperture's docs advise using read-only upstream keys, because
  every caller with a grant shares one credential.
- None of them offers request or spend budgets as a core feature.
- A compromised workload can still use the key for anything the key allows.
  The proxy stops the key from being stolen, but does nothing about misuse.

None of these products removes the stored key. Octo STS comes closest, for one
provider: it puts federation in front of GitHub, which doesn't federate on its
own, and keeps its policy in the repository it protects. Vercel Connect moves
the key to Vercel. It stores nothing only where the provider itself accepts
an identity.
[Vercel's deadline for long-lived keys](#vercels-deadline-for-long-lived-keys)
has more on it.

Secretive and age-plugin-se show the two ways to hold an enclave key on a
Mac. Secretive is a signed and notarized app, so its keys sit behind a
keychain access group and only its own bundle can use them. age-plugin-se
needs no signing identity, and any process that can read its identity file
can use the key. The design's signed and unsigned builds follow the same
split.

A search found no product that federates a laptop to Anthropic or OpenAI with
a hardware-held key. That is an absence in search results and not proof.

## Techniques that do not remove the stored key

- **Split keys and multi-party computation.** Products such as Privy and Lit
  use these for signing keys. A bearer API key has to be whole when it's sent,
  though, so whichever party reassembles it becomes the trusted holder.
- **Proof of possession added at a proxy.** DPoP, mTLS, and HTTP message
  signatures work only when the upstream checks the proof, and a provider with
  static keys doesn't. It's still possible to bind the hop between the task
  and a gateway.
- **Enclave custodians.** Turnkey and Privy keep signing keys in attested
  enclaves. The survey found no product that does this for arbitrary SaaS API
  keys.
- **Tokenization proxies from payments.** VGS can alias an API key and reveal
  it only on a route to an allowlisted host, and Evervault Relay is similar.
  Both are hosted services priced for payment data.
- **The Secure Enclave on a Mac.** It holds only P-256 keys. It can wrap other
  data with ECIES and require a fingerprint for each use, but a wrapped API key
  still has to be unwrapped into process memory before it can be sent.

## Detection

Decoy credentials catch a workload that goes looking for secrets. GitGuardian
and Tracebit sell this, and `canaryhook` and `agent-canary` are open-source
versions aimed at coding agents. A decoy reports a theft after it happens, but
can't prevent one.

GitHub's secret scanning partner program reports leaked keys to providers.
Whether to revoke a key is then up to the provider.

## What providers offer

### Providers that accept an outside identity token

| Provider | What was found | Checked |
| --- | --- | --- |
| Anthropic | A custom OIDC issuer can be registered with its public keys inline, so the issuer needs no public endpoint. ES256 and the RSA families are accepted, and the JWT header must carry a `kid`. The token lasts 60 seconds to 24 hours, and never more than twice the remaining life of the JWT it was exchanged for. Rules match on subject, audience, claims, or a CEL expression. A `jti` can be used once. The narrowest scope is `workspace:inference`, and nothing finer exists. The token is sent as `Authorization: Bearer`, where an API key uses `x-api-key`. The official SDKs do the exchange themselves from a token file, which they read again at every exchange. Creating issuers and rules takes an organization admin, through the Console or the Admin API with an OAuth login | read |
| OpenAI | Custom OIDC issuers, by discovery or with inline public keys, plus SPIFFE JWT tokens, and X.509 for the API. A mapping names a project and service account, and optional permissions narrow it. The page doesn't list accepted signing algorithms. An uploaded key set is documented on the SPIFFE page. For an issuer that isn't listed, the API guide says to contact support, and federation for Codex is a beta that has to be enabled | read |
| Stripe | Private preview. The issuers are AWS and Google Cloud. The access token lasts one hour | read |
| AWS | An IAM OIDC provider names an issuer by a "publicly available" `https` URL, with a path allowed and no port. AWS reads a discovery document there and the `jwks_uri` in it. It lists ES256 among the algorithms it takes, from RS256 to ES512. The key set can hold 100 RSA keys and 100 EC keys, and must hold no private member. `AssumeRoleWithWebIdentity` returns temporary credentials, which an SDK signs requests with. An AWS troubleshooting page adds that the key set is fetched at each exchange, so an issuer that isn't on the public internet doesn't work | read, except the last sentence, which is a summary |
| Microsoft Entra | A federated identity credential names an issuer, a subject, and one audience, each matched exactly with no wildcards. An application can have 20. "Only issuers that provide tokens signed using the RS256 algorithm are supported", and others "may work, but haven't been tested". The page calls the issuer "the URL of the external identity provider" and doesn't say there that the keys are fetched from it | read |
| Google Cloud | A workload identity pool can be given an OIDC issuer's key set as a file, for an issuer Google can't reach | summary |
| Tailscale | Federation with a token-exchange endpoint | summary |
| PlanetScale | OIDC from GitHub Actions and Depot CI | summary |
| Datadog | AWS roles, and GitHub through a Datadog action | summary |
| Hugging Face | Token exchange for organization members | summary |

### Platforms that give a workload an identity

| Platform | What was found | Checked |
| --- | --- | --- |
| Fly.io | A machine requests an OIDC token over a Unix socket at `/.fly/api`, and can set the audience. The issuer is `https://oidc.fly.io/<org>`, and `sub` is `<org>:<app>:<machine>`. Every request returns a new token with its own `jti`. The page doesn't name the signing algorithm or the discovery path. The live issuer serves a discovery document at the usual path and signs with RS256 | tested |
| Cloudflare Workers | No identity token for a Worker. A draft pull request in `workers-sdk`, opened on 2026-10-23, adds an identity binding behind a flag. Community projects run their own issuer as a second Worker | summary |
| GitHub Actions | An OIDC token from the Actions endpoint, according to Anthropic's federation page, which has a setup guide for it. GitHub's own page wasn't read | summary |
| Vercel | A deployment gets an OIDC token signed with RS256, with the team, the project, and the environment in `sub`. [Vercel's deadline for long-lived keys](#vercels-deadline-for-long-lived-keys) has the details | read |

### Providers with an API for minting keys

| Provider | What was found | Checked |
| --- | --- | --- |
| GitHub Apps | Installation tokens last an hour and can be limited to named repositories and a subset of permissions, never beyond what the installation has. The caller authenticates with a JWT. The endpoint's page doesn't say who a commit made with the token is attributed to | read |
| GitHub Apps, user tokens | A user token from the device flow lasts about eight hours and comes with a refresh token that lasts six months. Refreshing is said to need only the client ID. The token endpoints don't allow cross-origin requests from a browser | summary |
| OpenRouter | A management key creates and deletes API keys, and can't make completions itself. A created key can carry a credit limit that resets on a schedule. The page describes no expiry for created keys | read |
| Cloudflare | Tokens are created by API, with policies per resource, an expiry, and an IP condition | summary |
| OpenAI | An admin key creates and deletes service accounts and project keys | summary |
| Vercel | Tokens are created by API, with an expiry, per account, team, or project | summary |
| PlanetScale | Service tokens with a TTL | summary |
| SendGrid, Resend, Neon, Supabase, Twilio | Keys are created by API, with some scoping and no expiry, so the minter has to delete them | summary |

### Providers with static keys only

| Provider | What was found | Checked |
| --- | --- | --- |
| Stripe, outside the preview | Restricted keys are created in the dashboard. Sandboxes have their own keys | summary |
| Plaid | A client ID and a secret, sent as the `PLAID-CLIENT-ID` and `PLAID-SECRET` headers or in the request body. The sandbox and production have different secrets and different hosts. Plaid has an OAuth token endpoint, but the summaries tie it to its dashboard tools and not to the product endpoints | summary |
| Postmark | Account and server tokens, with no expiry | summary |
| Sentry | Tokens are created in the UI | summary |
| Linear | Personal keys are created in the UI | summary |
| Hugging Face | Fine-grained tokens that don't expire, with no creation API | summary |

## Vercel's deadline for long-lived keys

On 2026-10-22 Vercel published "Death to long-lived static credentials", by
Malte Ubl with Kevin Corbett. It was read for this survey on 2026-11-12,
with the Vercel documentation it links to. It is recorded here as a data
point about where the industry is headed, and because much of what Vercel
built for its own platform is a pattern grants can follow off it.

### What the article says

- Authentication between machines is where HTTPS was around 2010. The safe
  way exists and the unsafe way is still the default. Standards didn't
  change that for HTTPS. Tooling that made it easy did, with years of
  pressure behind it.
- A long-lived key leaks through repositories, chat, dependencies, and
  prompt injection, and it works until someone revokes it. Agents make this
  worse, because they are often given more access than their task needs.
  Encrypting a key at rest doesn't help against code that can read it in
  production.
- Vercel surveyed more than 1,000 SaaS vendors and found that 8.4% supported
  "secure authentication methods". The article doesn't say which methods
  counted.
- Three things stand in the way: setup that is harder than pasting a key,
  the latency of fetching or exchanging a token on the request path, and
  vendors having little reason to offer anything better.
- Its answer to the third is a deadline. By 2026-11-30 a Marketplace vendor
  that doesn't accept OIDC from Vercel gets a "Not secure" label on its
  listing. By January 2027 it is delisted. Vercel holds its own API and
  integrations to the same rule.

### What Vercel ships

| Piece | What was found | Checked |
| --- | --- | --- |
| OIDC tokens for a deployment | A JWT signed by Vercel with RS256. `iss` is `https://oidc.vercel.com/<team>`, or `https://oidc.vercel.com` in the global mode. `sub` is `owner:<team>:project:<project>:environment:<environment>`. `aud` defaults to `https://vercel.com/<team>`, and the SDK can exchange the token for one with another audience. A build's token lasts an hour and a function's two. A function receives its token in the `x-vercel-oidc-token` request header, and Vercel reuses one token for part of that time | read |
| Tokens in local development | `vercel env pull` writes a `VERCEL_OIDC_TOKEN` that lasts twelve hours into `.env.local` in the project. The token carries the `user_id` of whoever it was issued to. `VERCEL_OIDC_TOKEN_FILE` names a file that the SDK reads on every call, for an environment that keeps one fresh | read |
| Federation to the clouds | Guides for AWS, Google Cloud, and Azure. A helper passes the token to AWS's `AssumeRoleWithWebIdentity`, and another passes it to Azure's `ClientAssertionCredential` | read, for the reference page. The three guides weren't |
| A guide for an API that accepts the tokens | The API verifies a token with the `jose` library, fetching Vercel's keys from `/.well-known/jwks` under the issuer, and checks `iss`, `aud`, and `sub`. The caller sends the token as `Authorization: Bearer`, with no exchange | read |
| OIDC UI | Components a vendor copies into its own product: a form for writing a trust policy, and a verifier for the server. There are forms for Vercel, GitHub Actions, GitLab CI, Google, Bitbucket, AWS EKS, Azure, and "any OIDC issuer". The last takes an issuer, which is any `https` URL with no query or fragment, a required audience, a subject, and other claims. The verifier "discovers the issuer's JWKS, checks signature and expiry, then matches claims against your policies", and it matches strings exactly | summary of the pages. The verifier's source wasn't read |
| Vercel Connect | A broker. Code asks for a provider's token when it needs one and sends the request itself. Connect holds whatever is long-lived: an OAuth client and refresh tokens, or an API key. A token can stand for the application, for one of its users, or for a federated identity through the JWT bearer grant or token exchange. The SDK keeps tokens in memory and fetches a new one 30 seconds before the old one expires. It is billed for each token request: 500 a month are free, and the Pro plan pays $3.00 per 1,000 | read |
| What Connect asks of a provider | Discovery documents under RFC 8414 or OpenID Connect Discovery, `expires_in` on every token, and its redirect URL. It recommends dynamic client registration or client ID metadata documents, PKCE, and refresh tokens. A provider that lists the JWT bearer grant gets the federated kind of token | read |

### Where it meets grants

Connect reaches a provider in three ways, and they line up with the three
kinds of grant. Its federated tokens are the signed identity. Its API key
connector is the sealed key, held by Vercel where grants holds it on the
machine. Its managed OAuth clients are close to the remote minter in
[later.md](later.md), run by the host.

Both keep a short-lived token in memory and renew it shortly before it
expires. Both treat the cost of setup as the thing that decides whether
anyone uses the safe way: the article's first barrier is what the design
calls its main product risk.

### Where it stops

- On the developer's machine, the token for local development is a bearer
  token that lasts twelve hours, in a file in the project's directory.
  Anything that reads the directory reads it, a coding agent included. The
  article says nothing about local development.
- Outside a Vercel deployment, Connect asks for a Vercel access token, which
  is a long-lived key.
- For a vendor with only keys, Connect stores the key. The pages read don't
  say whether the application is then handed the key itself.
- The identity is the host's. A trust policy names a Vercel team, a project,
  and an environment, and moving to another host means writing each policy
  again.

### What grants takes from it

1. An issuer has to be fetchable. Vercel's guide and OIDC UI's verifier
   both get an issuer's keys from its address, and AWS does the same. A
   machine whose issuer was named under `issuer.grants.invalid` could be
   trusted by none of them. `grants init` asks for a real address now, and
   `grants issuer` writes the two files to publish there. The design's
   section "An issuer a provider can fetch" has the decision.
2. A provider may take the token itself. Vercel's guide has no exchange, and
   the signed token is the bearer credential. A provider-neutral kind for
   federation has to cover that form as well as Anthropic's, and
   [later.md](later.md#federation-for-any-provider) keeps the notes.
3. A token is for one audience. Vercel added custom audiences so that a
   token meant for one service can't be used at another. The issuer already
   signs each token for one provider.
4. Setup has to cost what a pasted key costs. This was already the aim, and
   a large platform naming it as the first barrier is the data point.

Three things it does are not for grants. A token in a file in the project
is what grants exists to remove. An identity that belongs to the host ties
an application to it. And a token that stands for one of a product's own
users is the application's business, which grants leaves to it.

### What isn't known

- Whether a vendor that adds OIDC for the deadline will accept any issuer
  but Vercel's. OIDC UI has a form for any issuer, and a vendor is free to
  ship only the one for Vercel. Vercel's guide reads the key set from
  `/.well-known/jwks` under the issuer and skips the discovery document, so
  a vendor that generalizes that code will look at a path grants doesn't
  write.
- Whether those verifiers accept ES256. Vercel signs with RS256, an enclave
  key can sign only ES256, and Microsoft documents RS256 alone.
- How many vendors will meet the deadline.

## Standards

Everything in this section comes from summaries.

- WIMSE, the IETF's workload identity work, has drafts but no RFCs.
- OAuth token exchange (RFC 8693) is stable, and OpenAI's exchange uses it.
  Anthropic's exchange is the JWT bearer grant (RFC 7523), so the two
  providers need separate exchange code.
- DPoP (RFC 9449) and HTTP message signatures (RFC 9421) are RFCs. The survey
  found no SaaS API that uses them in place of API keys.
- The identity assertion grant behind MCP's enterprise authorization is a
  draft. It needs a user session, so it doesn't cover unattended workloads.
- Fly uses macaroons in production, and Biscuit has a few production users.
- OpenID Connect Discovery is how a provider finds an issuer's keys without
  being handed them: a document at `/.well-known/openid-configuration`
  under the issuer's URL names a `jwks_uri`. AWS's page describes this, and
  it was read.

## Sources

- Vercel's article: https://vercel.com/blog/death-to-long-lived-static-credentials
- Vercel OIDC: https://vercel.com/docs/oidc,
  https://vercel.com/docs/oidc/reference, and
  https://vercel.com/docs/oidc/api
- Vercel Connect: https://vercel.com/docs/connect,
  https://vercel.com/docs/connect/concepts/tokens, and
  https://vercel.com/docs/connect/providers
- OIDC UI: https://ui.shadcn.com/oidc,
  https://ui.shadcn.com/oidc/docs/providers/custom, and
  https://ui.shadcn.com/oidc/docs/save-and-verify
- AWS: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_providers_create_oidc.html
  and https://repost.aws/knowledge-center/iam-oidc-idp-federation
- Microsoft Entra: https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-considerations
- Google Cloud: https://docs.cloud.google.com/iam/docs/workload-identity-federation-with-other-providers
- Anthropic: https://platform.claude.com/docs/en/manage-claude/wif-reference
  and https://platform.claude.com/docs/en/manage-claude/workload-identity-federation
- Fly.io: https://docs.fly.io/security/openid-connect
- Cloudflare Workers identity binding: https://github.com/cloudflare/workers-sdk/pull/16455
- GitHub installation tokens: https://docs.github.com/en/rest/apps/apps#create-an-installation-access-token-for-an-app
- OpenRouter: https://openrouter.ai/docs/features/provisioning-api-keys
- Plaid: https://plaid.com/docs/api/ and https://plaid.com/docs/api/oauth/
- OpenAI: https://developers.openai.com/api/docs/guides/workload-identity-federation
- Stripe: https://docs.stripe.com/workload-identity-federation
- Fly Tokenizer: https://github.com/superfly/tokenizer and
  https://fly.io/blog/tokenized-tokens/
- Tailscale Aperture: https://tailscale.com/docs/aperture/how-to/set-up-http-api-connector
- Infisical Agent Vault: https://github.com/Infisical/agent-vault
- Secretive: https://github.com/maxgoedjen/secretive
- age-plugin-se: https://github.com/remko/age-plugin-se
- Claude Code sandbox: https://code.claude.com/docs/en/sandboxing
- Claude Managed Agents vaults: https://platform.claude.com/docs/en/managed-agents/vaults
- Deno Sandbox: https://docs.deno.com/sandbox/
- Vercel Sandbox: https://vercel.com/blog/a-sandbox-without-a-network-boundary-is-only-half-a-sandbox
- E2B: https://e2b.dev/docs/sandbox/internet-access
- Cloudflare: https://developers.cloudflare.com/changelog/post/2026-04-13-sandbox-outbound-workers-tls-auth/
  and https://developers.cloudflare.com/ai-gateway/configuration/bring-your-own-keys/
- Docker Sandboxes: https://docs.docker.com/ai/sandboxes/configuration/credentials/
- Aembit: https://aembit.io/blog/securing-ai-agents-without-secrets/
- Keycard: https://docs.keycard.ai/guides/access-provider-apis/overview/
- Octo STS: https://edu.chainguard.dev/open-source/octo-sts/overview/
- VGS: https://docs.verygoodsecurity.com/vault/http-proxy/outbound-connection
- Evervault Relay: https://docs.evervault.com/relay
- Turnkey: https://docs.turnkey.com/solutions/key-management/overview
- GitGuardian on agents: https://blog.gitguardian.com/ai-coding-agents-credential-security/
- canaryhook: https://github.com/aiagentflow/canaryhook
- agent-canary: https://github.com/petrhromadka/agent-canary
- GitHub Apps: https://docs.github.com/en/rest/apps/apps
- Cloudflare tokens: https://developers.cloudflare.com/fundamentals/api/how-to/create-via-api/
- Vercel tokens: https://vercel.com/docs/rest-api/authentication/create-an-auth-token
- PlanetScale: https://planetscale.com/docs/api/oidc
- Datadog: https://docs.datadoghq.com/account_management/workload_identity_federation/
- Tailscale federation: https://tailscale.com/docs/features/workload-identity-federation
- SendGrid: https://www.twilio.com/docs/sendgrid/api-reference/api-keys/create-api-keys
- Resend: https://resend.com/docs/api-reference/api-keys/create-api-key
- Neon: https://neon.com/docs/manage/api-keys
- Twilio: https://www.twilio.com/docs/iam/api-keys/key-resource-v1
- Hugging Face: https://huggingface.co/docs/hub/en/oauth
