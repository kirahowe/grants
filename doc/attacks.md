# Attacks to consider

Status: a collection, started 2026-11-14. Nothing here is a decision.

The aim behind this work is secure distributed systems in the age of AI.
This document collects real attacks as examples of what that aim has to
answer. Each entry says what happened, what kind of attack it was, and
where grants stands against it. The [threat model](threat-model.md) is
where an attacker's position becomes part of the design, and an entry here
is a reason to read it again.

[prior-art.md](prior-art.md#vercels-deadline-for-long-lived-keys) keeps a
data point of another kind, about where the industry is headed.

## Railway, October 2026

A hosting platform was breached for the secrets its customers had stored
with it. The attacker went after AI provider keys, to sell.

### How far to trust this

Railway's postmortem, "Incident Report: October 21st Security Attack", was
last updated on 2026-11-10 and was read in full on 2026-11-13. Everything
under [What happened](#what-happened) comes from it.

An article about the incident, which the owner supplied, was also read. Its
author spoke to Railway's chief executive, and it quotes Northflank's
incident summary.

The rest came through summaries. Wiz's "Black October" report wasn't read.
What is said about it here comes from a tool's account of the Cloud
Security Alliance's research note of 2026-11-02, and from search summaries.
Northflank's status page and Railway's answer about workload identity were
seen only through search summaries.

### What happened

Times are UTC.

1. From 18 October the attacker signed up dummy accounts and probed the
   platform. Every attempt failed.
2. At 07:28 on 20 October it used an unknown flaw in the build system to
   read files on a virtual machine that many customers' builds shared. One
   file held the credential the build servers used to push images.
3. That credential was meant for build work "and nothing else". Railway's
   Temporal cluster accepted it as a trusted client all the same. Between
   13:50 and 15:30 the attacker read the stored histories of 353 builds,
   with their variables, and fetched a snapshot of Railway's own monorepo.
4. An alert on unusual calls to a registry paged the engineer on call at
   13:58. Railway halted builds at 17:03 and revoked the credential at
   17:28.
5. With the source in hand the attacker ran "agent fanouts" over it and
   probed endpoints that had been out of use for weeks, months, or years.
   At 03:26 on 21
   October it got a short-lived cloud credential, of the kind Railway's
   CI/CD system deploys with, through "an erroneously defined OIDC binding
   configuration". The postmortem doesn't say what was wrong with the
   binding.
6. The short-lived credential could read two internal credentials kept in
   that cloud environment: a longer-lived one for the production database,
   and an SSH private key. The SSH key opened a machine that orchestrates
   the fleet. A file on that machine held a longer-lived credential that
   could ask the key management service to decrypt.
7. Between 04:07 and 05:21 the attacker read encrypted variables from the
   database. It selected rows whose variable names matched regular
   expressions for AI provider keys, and it favoured customers with many
   variables. A further query matched cloud, database, and payment
   credentials. From 04:42 it decrypted what it had taken, through the key
   management service.
8. Railway disabled its cloud credentials and the decryption service at
   07:14. The attacker had no access after 09:25.

Each environment's variables were encrypted with that environment's own
key, and that key with a root key in a cloud provider's key management
service. The
root key "cannot leave the key management service", and the attacker never
needed it to.

What it cost:

- The variables of at most 1.85% of workspaces, about 100,000, could have
  been decrypted. Railway's logs identify environments and not variables,
  so it can't say which secrets were read.
- Railway estimates about $740,000 of unauthorized spend on the stolen
  keys.
- From 09:25 on 21 October Railway asked GitHub, GitLab, Anthropic, OpenAI,
  OpenRouter, SpaceXSI, Google, and Stripe to revoke keys. It couldn't yet
  tell which were exposed, so it "provided hashes of every key we held",
  and some providers revoked more at their own discretion.
- A running service whose key had been revoked stopped working normally,
  and its owner couldn't deploy a new key until builds came back. The last
  plans got builds back at 22:49 on 22 October.

What Railway changed:

- Each build runs in its own short-lived virtual machine, with a credential
  that can push one named image and do nothing else.
- Only the secrets service can reach the keys that decrypt. Each service
  that calls it can decrypt only what it needs, and every encrypt and
  decrypt is logged in one place.
- Internal credentials are short-lived, narrowly scoped, and issued just in
  time "wherever possible".
- CI was rebuilt, with "2FA approval and biometrics in critical areas", and
  systems that were no longer used were shut down.

### The wider campaign

Railway's postmortem calls the incident "one of a series of attacks on
platforms that hold AI keys". The rest of this section comes from
summaries.

Wiz counted nine AI developer platforms that disclosed an incident in
October 2026: Fireworks AI, Andromeda, Zeabur, Lightning AI, OpenCode,
Railway, Warp, CommandCode, and Northflank. It says "no single
vulnerability or dependency links the incidents". They share a target:
stored environment variables, and the AI keys among them.

Wiz followed two stolen Bedrock keys. A key was tested with a single call
within 30 minutes of exposure. One turned up in a reseller's pool seven
days later. The heavy use came in bursts, about 800,000 calls in 30 hours on one
key and about 1.7 million in 13 hours on the other.

Northflank's incident summary puts the first known decryption of its
customers' secrets between 02:39 and 03:08 on 30 October, and its first
alert at 11:43. It told customers to assume every environment variable had
been decrypted. The summaries found no published root cause.

### What kind of attack it is

- The attacker never touched a customer's application, repository, or
  laptop. It took the secrets from the platform that held them, and nothing
  a customer ran could have stopped it.
- The prize was a key that works from anywhere until someone revokes it.
  That is what makes one worth selling, and Railway believes these were
  passed on for use in distillation.
- The attacker was automated and fast. Railway says it faced "abliterated
  models with no safeguards". The foothold in the cloud came within
  fourteen hours of the first read of a build history, and decryption began
  76 minutes after that.
- Encryption at rest didn't help. The root key stayed in its service, and a
  credential that could ask the service to decrypt sat in a file.
- Short-lived credentials were part of the chain. One was handed out under
  a wrong trust rule, and it could read credentials that lasted longer than
  it did.

### Where grants stands

Nothing grants has built covers this. The issuer on a laptop answers for
code running as the developer, and the [threat model](threat-model.md) has
no attacker who has taken the host an application is deployed to.

Production is designed only as far as the [design](design.md#production)
and [later.md](later.md#production-targets) record, and none of it is
built. Against this attack that design gives three answers:

| Case | What the platform's store holds | What the attacker gets |
| --- | --- | --- |
| The platform gives a workload no identity. Railway's own answer in April 2026 was that it gives none | The key. The grant reads the platform's secret store | The key, to keep. Nothing changes |
| The platform gives an identity and the provider federates. Fly.io with Anthropic is one such pair | Nothing | Nothing from the store. If it can reach the platform's signer, credentials that last minutes, for as long as it stays in |
| The secret has no federated form: a database URL, a payment key, a webhook's signing secret | The secret, as a value | The secret, to keep, on any platform |

The second row isn't immunity. An attacker as deep in a platform as this
one was could plausibly sign as any customer's workload. What changes is
what the theft is worth. The credential dies within minutes of eviction, so
there is nothing to sell a week later. Recovery is the platform replacing
one signing key, where Railway's customers had to rotate every secret they
had stored. While the attacker is still inside, only a spend limit at the
provider bounds what it runs up.

The second row also needs nothing from grants. Fly's token is in a form
Anthropic accepts, and Anthropic's SDK does the exchange itself. What
grants can add is a path to it that costs
what pasting a key costs, and one file that describes the laptop and
production alike. After a breach that file also says which grants had a
stored secret to rotate and which had none.

### The chain in grants' terms

| Step | What failed | The same idea here |
| --- | --- | --- |
| A build credential was read from a shared machine | It was scoped by intent, and Temporal accepted it anyway | A scope counts only where the system that receives the credential enforces it, which is what [Who enforces scope](threat-model.md#who-enforces-scope) asks of every grant. Railway's fix, a credential for each build that can push one image, is principle 3 |
| The OIDC binding | A trust rule was wrong | With federation the rule is what a key used to be. grants writes one rule for each application, matched on a prefix of `sub` |
| A short-lived credential read an SSH key and a database credential | A credential that lasts minutes could read ones that don't expire | Principle 1. A federated credential shouldn't be able to read or mint anything that outlives it |
| The key management service decrypted for the attacker | The key couldn't leave, and whoever held the right credential could still use it | The enclave in the unsigned build, whose key "can be used but never read" by any process that can read its stored form. Railway's fix, one service that may decrypt, is the boundary the signed build adds |

### What it asks of the design

1. An attacker who has taken the host. The threat model would say what
   each kind of grant gives up to one: for a federated grant, identities
   until the platform evicts the attacker and replaces its signing key, and
   for a secret in the platform's store, the secret itself.
2. A bound that shows in production. A `:live` key in a platform's store is
   what was sold here, and a reviewer should see it as one, as on a laptop.
   A spend cap at the provider is the one thing `grants init` already asks
   about that would have made a Railway customer's loss smaller.
3. A check that a rule refuses. `grants doctor` tests that each grant
   works. It could also sign a subject outside the application's prefix and
   confirm that the provider turns it away, which is the test Railway's
   binding would have failed.
4. What a federated credential can reach. This matters when
   [short-lived credentials for a cloud's SDK](later.md#short-lived-credentials-for-a-clouds-sdk)
   are designed. A role that can read a secret store or create access keys
   gives a credential that lasts minutes the reach of one that never
   expires.

### Sources

- Railway's postmortem: https://blog.railway.com/p/incident-report-october-security-incident
- Railway's preliminary report: https://blog.railway.com/p/preliminary-report-october-security-incident
- Railway on workload identity: https://station.railway.com/questions/does-railway-provide-workload-oidc-token-67d87e3d
- The Cloud Security Alliance's research note: https://labs.cloudsecurityalliance.org/research/csa-research-note-northflank-ai-key-resale-pipeline-20261102/
- Northflank's status page: https://status.northflank.com/cmvv0rn5a092f14rutwccodpp
