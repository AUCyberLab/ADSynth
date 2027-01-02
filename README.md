# ADSynth: A Tool to Synthesize Realistic Active Directory Attack Graphs

[![Release](https://img.shields.io/github/v/release/AUCyberLab/ADSynth?label=release)](https://github.com/AUCyberLab/ADSynth/releases)
[![License: BSD-3-Clause](https://img.shields.io/badge/license-BSD--3--Clause-blue.svg)](LICENSE)
[![Paper](https://img.shields.io/badge/paper-DSN%202024-orange)](https://doi.org/10.1109/DSN58291.2024.00021)

ADSynth generates synthetic Active Directory attack graphs based on set-to-set mapping, an intrinsic property of AD systems. It models the structure of AD graphs, security permissions, and common administration misconfigurations following design guidelines from Microsoft and other organizations, producing realistic graphs at security levels ranging from vulnerable to extremely secure.

ADSynth can generate classic on-premises AD, **hybrid identity environments** that include on-prem AD federated with Microsoft Entra ID (Azure AD). ADSynth can also generate ADs with non-human identities, AI agent identities, schema-validated invariants, and end-to-end reproducibility tooling.

See our [project website](https://aucyberlab.github.io/adsynthesizer/) for details and the underlying paper.

## Features

- **Classic on-prem AD generation** — users, groups, computers, OUs, GPOs, ACL-based permissions, tier-based placement, and configurable misconfigurations.
- **Azure / Entra ID generation** — tenants, subscriptions, management groups, roles, users, groups, service principals, applications, key vaults, and VMs with RBAC.
- **Hybrid AD + Entra synthesis (experimental)** — multiple tenants per domain, per-link sync identities, and three sync modes (PHS, PTA, ADFS federation).
- **Non-human identities (NHIs)** — service principals, managed identities, automation accounts, and AI agents with hygiene priors (owner type, lifecycle, privilege bands).
- **Semantic invariant validation** — four schema-level invariants (I1–I4) automatically checked over the generated graph.
- **Reproducibility bundles** — config snapshot, 8-component seed vector, graph statistics, and SHA-256 manifest per run.
- **AI-driven parameter generation** — describe an organisation in natural language and have Azure OpenAI synthesise a full parameter set.
- **Multiple output formats** — Neo4j JSONL (importable via APOC) and BloodHound Community Edition OpenGraph zip.

## Used by

ADSynth graphs are the evaluation testbed in the following published work:

- N. L. Nguyen, N. Falkner and H. X. Nguyen. *Scalable Active Directory Defense with α-Metagraph*. RAID 2025. [doi:10.1109/RAID67961.2025.00073](https://doi.org/10.1109/RAID67961.2025.00073)
- Y. Zhang, M. Ward and H. X. Nguyen. *Rethinking Attack Path Management: A New Metric for Choke Points in Attack Graphs*. IEEE CSF 2025. [doi:10.1109/CSF64896.2025.00018](https://doi.org/10.1109/CSF64896.2025.00018)
- Q. H. Ngo, M. Guo and H. X. Nguyen. *Adaptive Wizard for Removing Cross-Tier Misconfigurations in Active Directory*. 2025. [arXiv:2505.01028](https://doi.org/10.48550/arXiv.2505.01028)

Downstream code built on ADSynth:

- [ADSynthMisconfig](https://github.com/YagzanManjunaath-TamilselviKalidasan/ADSynthMisconfig): misconfiguration percolation and mitigation experiments on ADSynth graphs.

Using ADSynth in a paper, tool or course? Open an issue or a pull request and we will list it here.

## Requirements

- Python 3.8+
- Dependencies in `requirements.txt` (`tabulate`, `neo4j==4.4.10`)
- Optional: Neo4j 4.x with APOC for graph import; BloodHound CE v8.0.0 or later for visualisation; Azure OpenAI credentials and the packages `openai` and `python-dotenv` for `smartparams`.

## Installation

```
$ git clone https://github.com/AUCyberLab/ADSynth.git
$ cd ADSynth
$ pip install -r requirements.txt
```

## Quick Start

ADSynth provides **two entry points**:

| Entry point | Best for |
|---|---|
| `python -m adsynth` | Interactive exploration; classic / Azure-only / hybrid generation; importing into Neo4j. |
| `python run.py` | Reproducible batch runs of the hybrid pipeline with seed vectors and BloodHound export. |

### Interactive CLI

```
$ cd ADSynth
$ python -m adsynth
```

(From any other working directory: `PYTHONPATH=<YOUR-PATH>/ADSynth python -m adsynth`.)

This opens a `cmd` prompt. Typical session:

```
(Cmd) setparams adsynth/experiment_params/secure_1k.json
(Cmd) generate_hybrid_v2
(Cmd) exit
```

### Batch / scripted CLI

```
$ python run.py --seed 42 --output-dir generated_datasets --run-id my-run
```

Produces under `generated_datasets/my-run/`:

- `graph.jsonl` — the graph, with one node/edge per line (see [Output formats](#output-formats))
- `<run-id>_bloodhound.zip` — BloodHound CE import bundle
- `config.json`, `seed.json`, `graph_stats.json`, `manifest.json` — reproducibility bundle

Re-run an identical graph with `python run.py --seed-file generated_datasets/my-run/seed.json --config generated_datasets/my-run/config.json`. ADSynth writes the new files to `generated_datasets/my-run-rerun/`, so that the first run stays unchanged.

A `config.json` from version 2.0.0 has values for `nServicePrincipals`, `nManagedIdentities`, `nAutomationAccounts` and `ownerTypeDistribution`, which that version ignored. The current version uses these values, so set them to `null` before you run such a file again.

## Interactive command reference

All commands of the `python -m adsynth` prompt:

### Configuration

| Command | What it does |
|---|---|
| `setdomain <FQDN>` | Set the AD domain (default `TESTLAB.LOCALE`). |
| `adconfig` | Choose a preset security level: `Low`, `High`, or `Customized` (recommended — uses parameters from `setparams`). |
| `setparams <path>` | Load a parameter JSON file. Template at `params_template.json`; parameter docs in `params_list.xlsx` or on the [website](https://aucyberlab.github.io/adsynthesizer/). Ten ready-made presets ship under `adsynth/experiment_params/` — see below. |
| `smartparams` | Generate a full parameter set from a natural-language org description via Azure OpenAI. Requires the packages `openai` and `python-dotenv`, and `AZURE_OPENAI_API_KEY`, `AZURE_OPENAI_ENDPOINT`, and `AZURE_OPENAI_DEPLOYMENT_NAME` in the file `.env` in the main folder. Outputs to `adsynth/experiment_params/ai_generated_*.json`. |

### Graph generation

| Command | Generates |
|---|---|
| `generate` | Classic on-prem AD graph (users, groups, computers, OUs, GPOs, ACLs, sessions), and [certificate services](#certificate-services-ad-cs) if you switch them on. |
| `generate_azure` | Azure-only / Entra-ID graph (tenants, subscriptions, roles, users, groups, service principals, key vaults, VMs, RBAC, misconfig edges). |
| `generate_hybrid` | **Experimental, and no longer developed.** Combined on-prem AD + Entra tenant with sync (v1 implementation). Use `generate_hybrid_v2` for new work. |
| `generate_hybrid_v2` | **Experimental.** Newer hybrid pipeline with nine phases: on-prem AD → multi-tenant Entra with posture / orgType → per-link `SyncIdentity` plus PHS / PTA / ADFS infrastructure → `SYNCED_TO` user mappings → non-human identities (service principals, managed identities, automation accounts, AI agents) → [certificate services](#certificate-services-ad-cs) if you switch them on → [cloud content and agent identities](#cloud-content-and-agent-identities) if you switch them on → semantic invariant validation (I1–I4) → JSON export. |

### Neo4j integration

| Command | What it does |
|---|---|
| `neo4jconfig` | Configure Neo4j connection (URL, user, password, encryption). |
| `connect` | Test the configured connection. |
| `cleardb` | Wipe all nodes/edges from Neo4j in 10 000-row batches and reset schema constraints. |
| `importdb` | Import a generated JSON file, or the `graph.jsonl` of `run.py` (type its full path), into a plain Neo4j instance via APOC. The APOC plugin jar must be installed in Neo4j, not only configured in `apoc.conf` (see `docs/Neo4J_guides.pdf`). This route targets Neo4j and legacy BloodHound. For BloodHound CE use the OpenGraph zip instead (see [Output formats](#output-formats)). |

### Misc

| Command | What it does |
|---|---|
| `about` | Print version banner. |
| `help [topic]` | List commands or describe one. |
| `exit` | Quit. |

## Batch CLI (`run.py`)

The hybrid v2 pipeline as a non-interactive script with full reproducibility support. It creates users, groups, non-human identities and sync links, but no permissions, sessions or misconfigurations. For a graph with these, use `generate_hybrid_v2`. We no longer develop `run.py`, and we add new content to `generate_hybrid_v2` only.

```
python run.py [options]
  --config PATH         Hybrid configuration JSON (merged with defaults).
  --seed INT            Global seed (default: 42). Expanded into 8 sub-seeds.
  --seed-file PATH      Load a previously written seed.json (overrides --seed).
  --output-dir DIR      Output directory (default: Output.outputDir in the configuration,
                        generated_datasets).
  --run-id STR          Run identifier (default: the one in the seed file, otherwise
                        run-YYYYMMDD-HHMMSS-<uuid6>).
  --no-validate         Skip semantic invariant checks.
  --registry-info       Print the schema registry summary and exit.
```

The 8-component seed vector covers domains, tenants, users, groups, NHIs, sync links, and misconfigurations independently, so each subgraph can be reseeded without disturbing the others. Only a part that depends on another part changes with it. For example, the number of non-human identities follows from the number of users. The component for misconfigurations has no effect yet, because `run.py` does not create any. The `manifest.json` records SHA-256 digests of every artefact in the bundle except the BloodHound zip file.

## Parameter presets

Ten ready-made parameter sets ship under `adsynth/experiment_params/`:

| File | Purpose |
|---|---|
| `secure_{1k,5k,10k,50k,100k}.json` | Low-misconfig baselines at 1 k – 100 k nodes. |
| `vul_{1k,5k,10k,50k,100k}.json` | High-misconfig baselines at 1 k – 100 k nodes. |
| `ai_generated_*.json` | Outputs from `smartparams`. |

> The current `secure_*` and `vul_*` presets are tuned for the on-prem pipeline (`generate`). The Azure and hybrid pipelines also read other sections, which the presets and `params_template.json` do not have. They use the built-in defaults for every section that is missing. The command `generate_azure` reads the `AZRole`, `AZUser`, `AZGroup`, `AZSubscription`, `AZMisconfig`, etc. sections, and `generate_hybrid` reads the same sections except `AZUser`. The command `generate_hybrid_v2` reads the `hybrid` section, which has the number of tenants, their posture, the sync modes and the share of synchronized users. It also reads the sections `CloudContent` and `AgentIdentity`, which are in `params_template.json`. To change these values, copy the sections from `adsynth/adsynth_templates/default_config.py` into your parameter file. The command `smartparams` writes the `AZ*` sections too.
>
> The shares in `ACLsProbability` and `nonACLsProbability` are weights, so they do not have to add up to 100. A permission type without a share does not occur in the graph. Version 2.0.0 replaced the shares with its built-in ones when they did not add up to 100.

The interactive commands use the setting `seed`. Two runs with the same settings and the same seed give the same objects, names and relationships. Only the random identifiers differ, such as those of tenants and OUs, and the times. With the seed 0, every run gives another graph.

The presets differ in more than their size. For example, `secure_1k` has 30% administrators, and the other `secure_*` presets have 10%. A user is in 8 to 10 security groups in `vul_1k`, in 3 to 5 in `vul_5k` and `vul_10k`, and in 8 or 9 in `vul_50k` and `vul_100k`. The shares of the misconfigurations differ too. A difference between two presets is therefore not an effect of the size alone. To study the size, copy one preset and change only `nUsers` and `nComputers`.

### Graphs from version 2.4.0 and earlier

Do not compare on-premises or hybrid graphs from version 2.4.0 or earlier with graphs from version 2.5.0. In version 2.5.0, we corrected three kinds of relationships that give no rights in Windows:

- **Distribution groups in admin groups.** A distribution group is a group for email. Windows [follows only security groups](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-drsr/86047784-82f7-4729-a17a-2b615ebc709b) when it computes the rights of an account, so the members of a distribution group do not get the rights of the admin group. Up to version 2.4.0, half of the regular groups that we added to admin groups were distribution groups. In version 2.5.0, all of them are security groups.
- **Rights of `ACCOUNT OPERATORS`.** This group had the right `GenericAll` on the organizational unit (OU) `DOMAIN CONTROLLERS`. Microsoft [excludes this OU](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-identifiers) from the rights of the group, so we removed the relationship. In directed graphs, we also removed it for each domain controller, because the group [controls only the other computers](https://specterops.io/blog/2025/06/25/untrustworthy-trust-builders-account-operators-replicating-trust-attack-aorta/).
- **Delegation of groups.** The relationship `AllowedToDelegate` could start at a group and end at an OU. In Windows, this delegation is [an attribute of one user or computer](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-ada2/86261ca1-154c-41fb-8e5f-c6446e77daaa). In version 2.5.0, it starts at an enabled user in the group and ends at an enabled computer in the OU. Without such a user or computer, we add no relationship.

For the same settings and seed, all objects and all other relationships of the on-premises part stay the same. The next table has the share of regular users with a path to `DOMAIN ADMINS` in graphs of `generate`. Regular users are the enabled users in the OU `T2 Enabled User Accounts`. A path can pass through every relationship except `GpLink` and the two replication rights `GetChanges` and `GetChangesAll`. An account with both of these rights can copy the directory, so we count it as an account with control of the domain.

| Settings | Seeds | Regular users | Version 2.4.0 | Version 2.5.0 |
|---|---|---|---|---|
| Default | 101 to 120 | 2,247 | 27.5% | 12.9% |
| `secure_1k` | 101 to 120 | 8,649 | 0.49% | 0.43% |
| `secure_5k` | 101 to 120 | 34,149 | 0.01% | 0.01% |
| `secure_10k` | 101 to 120 | 56,384 | 0.04% | 0.04% |
| `secure_50k` | 101 to 105 | 64,102 | 0.02% | 0.02% |
| `secure_100k` | 101 to 105 | 142,239 | 0.02% | 0.02% |
| `vul_1k` | 101 to 120 | 8,551 | 96.5% | 98.6% |
| `vul_5k` | 101 to 120 | 30,729 | 100.0% | 95.7% |
| `vul_10k` | 101 to 120 | 50,119 | 100.0% | 96.8% |
| `vul_50k` | 101 to 105 | 63,066 | 100.0% | 99.9% |
| `vul_100k` | 101 to 105 | 126,435 | 100.0% | 99.9% |

The values of version 2.4.0 include the paths through the wrong relationships. In the `vul_*` presets from `vul_5k` on, the number of memberships in admin groups by mistake also rises, for example from 615 to 833 per graph in `vul_5k`. Version 2.4.0 chose from only 20 distribution groups, so many of its random choices gave the same membership again. In `vul_1k`, the number stays at 42 per graph, but more different groups have such a membership, so the share of users rises. The `secure_*` presets have no group in an admin group by mistake, so only the other two corrections change them.

## Certificate services (AD CS)

Active Directory Certificate Services (AD CS) issues certificates with which accounts can log in to the domain. A misconfigured certificate template can therefore give an ordinary account control of the domain. ADSynth adds AD CS to the graphs of `generate` and `generate_hybrid_v2` when you set `ADCS.enabled` to 1 in your parameter file:

```json
"ADCS": {"enabled": 1}
```

The part is off by default. When it is on, all other objects and relationships of the graph stay the same for the same seed. Only the domain controllers get four new properties and the relationship `DCFor` to the domain. You can compare two graphs that differ only in the misconfigurations (`misconfigured` 0 and 100).

| Setting | Default | Meaning |
|---|---|---|
| `enabled` | 0 | 1 adds AD CS. |
| `nCAs` | 1 | Number of certificate authorities (CAs) that issue certificates to accounts. One offline root CA is always there too. |
| `nTemplates` | 10 | Number of templates of the organization, in addition to 11 default templates. |
| `misconfigured` | 35 | Chance in percent that the network has misconfigurations. |
| `nMisconfigurations` | 1 | Number of misconfigurations in such a network. |
| `classProbability` | `ESC1` 40, `ESC3` 10, `ESC4` 40, `ESC13` 10, all others 0 | Weights of the classes in the next two tables. |

| Class | Misconfiguration | Relationship in the graph |
|---|---|---|
| [ESC1](https://specterops.io/blog/2021/06/17/certified-pre-owned/) | The requester chooses the account in a login certificate. | `ADCSESC1` to the domain |
| [ESC3](https://specterops.io/blog/2021/06/17/certified-pre-owned/) | The requester becomes an enrollment agent, who requests certificates for other accounts. | `ADCSESC3` to the domain |
| [ESC4](https://specterops.io/blog/2021/06/17/certified-pre-owned/) | The requester can change a template. | `ADCSESC4` to the domain |
| [ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/) | A certificate gives the rights of a privileged group. | `ADCSESC13` to the group |

Five further classes are off by default, because they need unusual settings or rights. To use one of them, give it a weight, for example `"classProbability": {"ESC9": 1}`. Three terms are necessary to read the table. The security identifier (SID) is the unique number of an account. The user principal name (UPN) is its login name, and a user with control over an account can change it. TLS is the protocol for encrypted connections, over which accounts can log in too.

| Class | Misconfiguration | Relationship in the graph |
|---|---|---|
| ESC6 | A CA accepts any account name that the requester adds to a request. In addition, either a template leaves the SID out of its certificates (a), or a domain controller accepts the UPN alone for a login over TLS (b). | [`ADCSESC6a`](https://bloodhound.specterops.io/resources/edges/adcs-esc6a) or [`ADCSESC6b`](https://bloodhound.specterops.io/resources/edges/adcs-esc6b) to the domain |
| ESC9 | A template leaves the SID out of its certificates, and a domain controller accepts them. An attacker who controls a user (a) or a computer (b) can give it the name of another account. | [`ADCSESC9a`](https://bloodhound.specterops.io/resources/edges/adcs-esc9a) or [`ADCSESC9b`](https://bloodhound.specterops.io/resources/edges/adcs-esc9b) to the domain |
| ESC10 | As ESC9, but a domain controller accepts the UPN alone for a login over TLS, so a default template is sufficient. | [`ADCSESC10a`](https://bloodhound.specterops.io/resources/edges/adcs-esc10a) or [`ADCSESC10b`](https://bloodhound.specterops.io/resources/edges/adcs-esc10b) to the domain |
| ESC14 | A group can link a certificate of its own to the account of a domain administrator. | [`WriteAltSecurityIdentities`](https://bloodhound.specterops.io/resources/edges/write-alt-security-identities) to the administrator |
| ESC16 | As ESC6, but the CA leaves the SID out of all certificates. | [`ADCSESC16`](https://bloodhound.specterops.io/resources/edges/adcs-esc16) to the domain |

For ESC6, ESC9 and ESC10, ADSynth selects variant a or b at random. ESC6, ESC9, ESC10 and ESC16 also change settings of a CA or of a domain controller, and ESC9 and ESC10 add a right on a regular user or a workstation. One setting can open several escalations. For example, a domain controller that accepts the UPN alone allows ESC10 for everyone who controls a user. Microsoft [ended the support](https://support.microsoft.com/help/5014754) for the setting behind ESC9 in September 2025, so ESC9 exists only in networks without later updates.

The group that can use a misconfiguration is `DOMAIN USERS`, `DOMAIN COMPUTERS` or a random security group of a department. For ESC16 and variant b of ESC6, all accounts can use it. The server of a CA also has the relationship `GoldenCert` to the domain, because its administrator can sign any certificate.

Consider these points when you search for attack paths:

- Relationships with the property `traversable` set to `false` describe the structure of AD CS, for example `Enroll` and `PublishedTo`. An attack path must not follow them. Without this rule, almost every account reaches the domain.
- An escalation starts at the first group that has all the necessary rights, as in BloodHound. Every member of the group can use it.
- `DOMAIN ADMINS` and `ENTERPRISE ADMINS` also have `ADCSESC1`, `ADCSESC3` and `ADCSESC4`, because they control every template. These relationships are not misconfigurations.

The exporter leaves out the escalations and the other relationships that BloodHound computes itself from the exported data.

**Sources and assumptions.** Microsoft estimates that 30% to 40% of the environments with AD CS have at least one severe misconfiguration ([source](https://techcommunity.microsoft.com/blog/microsoftthreatprotectionblog/3980265)), and we use 35%. The estimate does not give the share of each class. The weights of the classes, the templates of the organization, the groups with rights on them and the details of the five further classes are our assumption. We follow the [default templates](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts) of Microsoft, but simplify their access rights. The classes ESC2, ESC5, ESC7, ESC8, ESC11, ESC12 and ESC15 are missing. The command `generate_hybrid_v2` also writes a file with the on-premises part only, which has no AD CS.

## Cloud content and agent identities

By default, a tenant of `generate_hybrid_v2` has only synchronized users and non-human identities. Two further parts add the objects and rights that an attacker uses in Entra ID and Azure. The first part, cloud content, adds directory roles, administrators, groups, subscriptions, virtual machines, key vaults and applications. The second part adds agent identities, which are the accounts of AI agents in [Microsoft Entra Agent ID](https://learn.microsoft.com/en-us/entra/agent-id/). Both parts are off by default, and agent identities need the cloud content:

```json
"CloudContent": {"enabled": 1},
"AgentIdentity": {"enabled": 1}
```

When you switch on a part, all other objects stay the same for the same seed, and so do all relationships that BloodHound does not compute. You can therefore compare two graphs that differ only in one part or only in the misconfigurations. With agents, some administrators of a tenant get a further role. A computed relationship to such an administrator, for example `AZResetPassword`, can therefore disappear.

| Setting of `CloudContent` | Default | Meaning |
|---|---|---|
| `enabled` | 0 | 1 adds cloud content to every tenant. |
| `nGlobalAdmins` | 3 | Number of accounts with the role Global Administrator. Seven other administrator roles have one account each. |
| `nSubscriptions` | 3 | Number of Azure subscriptions, each with two to four resource groups. |
| `usersPerGroup` | 15 | One group is created for this number of users of the tenant. |
| `usersPerVM`, `usersPerKeyVault` | 20, 60 | The same for virtual machines and key vaults. |
| `misconfigured` | `good` 10, `average` 35, `poor` 70 | Chance in percent that a tenant has misconfigurations, for each security posture. |
| `nMisconfigurations` | 1 | Number of misconfigurations in such a tenant. |
| `serversInAzure` | 0 | Share of the servers of Active Directory that run as virtual machines in Azure, in percent. |

An agent does not have credentials of its own. They belong to its blueprint, which is the template of one or more agents. An account that controls a blueprint therefore controls all its agents. Microsoft requires a sponsor, who is responsible for the agent, and an owner is optional.

| Setting of `AgentIdentity` | Default | Meaning |
|---|---|---|
| `enabled` | 0 | 1 adds agent identities to every tenant. |
| `usersPerBlueprint` | 50 | One blueprint is created for this number of users of the tenant. |
| `agentsPerBlueprint` | [1, 5] | Smallest and largest number of agents of a blueprint. |
| `ownedBlueprints`, `ownedAgents` | 60, 20 | Share of blueprints and of agents with an owner, in percent. |
| `agentUsers` | 30 | Share of agents with a user account of their own, in percent. |
| `inheritablePermissions` | 60 | Share of blueprints whose agents inherit the permissions of the blueprint, in percent. |
| `delegatedGrants` | 30 | Share of agents that can act for one to three users, in percent. |
| `misconfigured`, `nMisconfigurations` | as above | The same settings for the misconfigurations of agents. |

The misconfigurations give a right to an ordinary user, who is no administrator in Active Directory, or to an ordinary group:

| Part | Misconfiguration | Consequence |
|---|---|---|
| Cloud content | A synchronized user has a role that controls the tenant. | The password of an on-premises account gives control of the tenant. |
| Cloud content | A user owns an application with a permission that controls the tenant. | The user adds a secret to the application and logs in as the application. |
| Cloud content | A group is owner of a subscription. | Every member controls all resources in the subscription. |
| Agents | An agent has the role AI Administrator, and a user owns its blueprint. | The user can add credentials to every blueprint of the tenant. |
| Agents | An agent is contributor on a subscription, and a user owns its blueprint. | The user controls all resources in the subscription. |

**Servers of Active Directory in Azure.** With `serversInAzure`, you connect the tenants to Active Directory (AD). For each selected server, we add a virtual machine to a tenant that synchronizes with the domain of the server. The relationship `IsComputer` leads from the virtual machine to the computer object of the server. An account with the role Virtual Machine Contributor can [run commands](https://learn.microsoft.com/en-us/azure/virtual-machines/windows/run-command) on the machine as its system account, and in AD this account acts as the computer object. An attack path can therefore lead from a user through a blueprint, an agent and a virtual machine to the domain.

We select only servers with an enabled computer object, and never a domain controller or the server of a certificate authority. The new machines have no managed identity. They also have no relationship `AZVMAdminLogin`. The [login with Entra ID](https://learn.microsoft.com/en-us/entra/identity/devices/howto-vm-sign-in-azure-ad-windows) joins a machine to Entra ID, and a machine with this join is [not joined to an on-premises AD domain](https://learn.microsoft.com/en-us/intune/solutions/cloud-native-endpoints/entra-join-types).

Consider these points when you search for attack paths:

- Relationships with the property `traversable` set to `false` give no control of an object, and an attack path must not follow them. They are `AZAgent_Sponsors`, `HasAppPermission`, the three relationships of a delegated permission, and the permissions of Microsoft Graph such as `AZMGGroup_ReadWrite_All`.
- Relationships with the property `computed` set to `true` follow from roles and permissions, for example `AZResetPassword`. We compute them with the conditions of BloodHound CE 9.11.2, and the exporter leaves them out, because BloodHound computes them itself.
- A delegated permission is an object of the type `DelegatedGrant`, because it holds only for one agent together with one user.
- The older AI agents with the property `isAIAgent` are ordinary service principals. They stay in the graph and are not agent identities.

BloodHound CE has no types for agent identities and for the relationship `IsComputer`. Before you upload a graph with agents or with servers in Azure, install the two files in the folder `bloodhound_schemas` on the page OpenGraph Management, or send each file to the address `/api/v2/extensions` with the method PUT. The server needs the feature `opengraph_extension_management`. Without these files, you can query agents with Cypher, but the pathfinding does not pass through them. If you installed the files of version 2.5.0, install `permissions.json` again, because the relationship `ADSynth_IsComputer` is new.

If your BloodHound server uses Neo4j as its graph database, create this index before you upload a large graph:

```
CREATE INDEX adsynth_objectid IF NOT EXISTS FOR (n:ADSynth) ON (n.objectid)
```

In our test with 13,954 objects and 54,529 relationships, BloodHound CE 9.11.2 read the file in 22 seconds with the index and in 20 minutes without it. A server with PostgreSQL does not need this step.

**Sources and assumptions.** The roles and their identifiers come from [Microsoft's list](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/permissions-reference). Agents get only roles and permissions that [Microsoft allows for agents](https://learn.microsoft.com/en-us/entra/agent-id/authorization-agent-id). The types with the prefix `AZAgent_` follow the [documentation of SpecterOps](https://github.com/SpecterOps/bloodhound-docs/tree/main/docs/openhound/collectors/entra-agents) for BloodHound Enterprise. That extension is in beta, so the names can change.

We model blueprints that can have several agents, and not the variant in which a blueprint and its only agent share one identifier. The service principal of an agent has no relationship `AZContains` from the tenant. With this relationship, BloodHound would compute that an application administrator can add a secret to the agent, which is not possible.

We found no public data on the number of agents, their owners, their rights or the frequency of these misconfigurations, so all numbers in the two tables of settings are our assumptions. We also assume that only teams of Engineering, IT and Operations have rights on Azure resources. In 20 graphs with the default settings of both parts, a regular user had a path to control of the tenant in 14 of 60 tenants. Without misconfigurations, no tenant had such a path.

We also found no public data on the share of servers that run in Azure. The chance that a team (30%) or an agent (10%) is contributor on such a machine is our assumption. The next table has the share of regular users with a path to `DOMAIN ADMINS`, over 20 graphs with both parts and without misconfigurations of the cloud content and the agents. A path follows the rule of the table for `generate` [above](#graphs-from-version-240-and-earlier). It also follows the cloud relationships with `traversable`, `IsComputer`, and the link between a user in AD and the synchronized account.

| Settings | `serversInAzure` 0 | 30 | 100 |
|---|---|---|---|
| Default | 17.2% | 55.7% | 71.6% |
| `secure_1k` | 2.0% | 6.6% | 13.2% |
| `vul_1k` | 98.9% | 99.2% | 99.4% |

## Hybrid mode in detail

> **The hybrid part is experimental.** We did not compare its graphs with the data of a real network, and the following content is missing:
>
> - `generate_hybrid_v2` creates roles, groups and Azure resources in a tenant only if you switch on the [cloud content](#cloud-content-and-agent-identities). Its virtual machines have a connection to the computers of Active Directory only if you set `serversInAzure`.
> - `run.py` creates no permissions, sessions, roles or misconfigurations. Its synchronized cloud users belong to no group, and its non-human identities have no edges.
> - In `generate_hybrid_v2`, the servers for synchronization, PTA and ADFS are separate types of objects, not computers. They belong to no OU and no group.
>
> The on-premises part of `generate_hybrid` and `generate_hybrid_v2` comes from the same generator as the graphs of `generate`.

Hybrid mode models a federated identity environment in which one or more on-prem AD domains synchronise with one or more Microsoft Entra ID tenants. For every sync link the pipeline emits:

- a **`SyncIdentity`** node with `linkKey`, `syncMode`, `ownerType`, `lifecycle`;
- an **`EntraConnect`** **server** that hosts the `SyncIdentity`, plus a `PTAAgent` server for PTA and Mixed links and an `ADFS` server for ADFS and Mixed links;
- a **sync mode** drawn from the configured distribution: PHS (default 60 %), PTA (20 %), ADFS (10 %), Mixed (10 %);
- the corresponding edges: `SYNC_LINK`, `SERVICES_LINK`, `SYNCS_TO`, `RUNS_ON`, `HOSTS_PRINCIPAL` (from the server to its `SyncIdentity`), `HAS_PTA_AGENT`, `IS_FEDERATED_WITH`, and per-user `SYNCED_TO`.

Four semantic invariants (`adsynth/hybrid_system/invariant_validators.py`) are checked on every run of `run.py` and `generate_hybrid_v2`:

- **I1** — every sync link has exactly one `SyncIdentity` running on an Entra Connect server.
- **I2** — every PTA link has a `PTAAgent` server linked by `HAS_PTA_AGENT`.
- **I3** — every ADFS link has an `ADFS` server, and an `IS_FEDERATED_WITH` edge from the domain to the tenant.
- **I4** — every PHS / Mixed link emits `SYNCED_TO` user mappings, if its domain has enabled users.

Non-human identities are sized per tenant via `N_generic(t) = clamp(⌊0.14·U_t⌋, 6, 2500)` and split across service principals, managed identities, automation accounts, and (only in `generate_hybrid_v2`) AI agents. In the configuration of `run.py`, numbers in the section `NonHumanIdentity` replace this formula.

## Output formats

### Neo4j JSONL (default)

One JSON object per line — a node or a relationship — matching the [Neo4j APOC export format](https://neo4j.com/labs/apoc/4.1/export/json/).

- **Node** — `{"id":"0","labels":["Base","User"],"properties":{…},"type":"node"}`. Ignore the `Base` label; the next label is the type.
- **Edge** — `{"type":"relationship","id":"r_258","label":"MemberOf","start":{"id":…,"labels":[…]},"end":{"id":…,"labels":[…]},"properties":{…}}`.
- **Edge in a `graph.jsonl` of `run.py`** — `{"type":"relationship","start":"<id>","end":"<id>","relType":"MEMBER_OF","properties":{…}}`. Both `importdb` and the BloodHound exporter can read the two layouts.

Import into Neo4j with APOC (see `docs/Neo4J_guides.pdf`) and visualise in [BloodHound](https://bloodhound.readthedocs.io/en/latest/).

> **Using the Neo4j container from the BloodHound CE docker-compose?** It ships without APOC. Copy the `apoc-*-core.jar` matching your Neo4j version into the container's `plugins` folder (or set `NEO4J_PLUGINS=["apoc"]` on the service) before running `importdb`. Also note that BloodHound CE does not pick up data written straight into Neo4j, because CE expects data to arrive through its own ingest pipeline. For CE, use the OpenGraph zip below.

### BloodHound CE OpenGraph zip

`run.py` automatically emits a BloodHound CE-compatible zip alongside the JSONL. To export the graph of an interactive command, or to re-export an existing `graph.jsonl`:

```
python bloodhound_exporter.py --jsonl <path-to-graph-file> \
                              --output-dir <out-dir> \
                              --run-id my-run
```

Upload the resulting `*_bloodhound.zip` via BloodHound CE (v8.0.0 or later) → **Upload Files**. For full support of these files, BloodHound CE needs [PostgreSQL as its graph database](https://bloodhound.specterops.io/opengraph/developer/graph-data).

Objects and edges that have no type in BloodHound get the prefix `ADSynth_`, for example `ADSynth_SyncIdentity`. You can query them with Cypher, but the pathfinding of BloodHound does not follow these edges. BloodHound computes `AdminTo`, `CanRDP`, `ExecuteDCOM` and `CanPSRemote` itself, so the exporter writes these rights as members of the local groups of each computer. It computes the escalations of [AD CS](#certificate-services-ad-cs) as well, so the exporter leaves them out. BloodHound also computes `AZAddMembers`, `AZAddSecret` and `AZResetPassword` itself, but only from roles. In the graphs of `generate_azure`, these edges do not follow from roles, so they get the prefix too. In the graphs of `generate_hybrid_v2`, they follow from the [cloud content](#cloud-content-and-agent-identities), and the exporter leaves them out.

## Testing

```
python tests/test_week2.py    # 48 tests — topology generators
python tests/test_week3.py    # 60 tests — principals, NHIs, invariants
python tests/test_regressions.py    # 185 tests — interactive commands, exports, corrected defects
python tests/test_certificate_services.py    # 113 tests — AD CS, with a second calculation of every escalation
python tests/test_cloud_and_agents.py    # 109 tests — cloud content and agent identities, with a second calculation
python tests/test_azure_servers.py    # 69 tests — servers of Active Directory in Azure
```

The first three suites include CLI end-to-end checks against `run.py` and exercise the deterministic-seed contract.

## Project layout

```
adsynth/
  ADSynth.py              Interactive CLI (MainMenu cmd loop)
  DATABASE.py             In-memory node/edge stores + RUN_ID / TENANT_METADATA
  adsynth_templates/      Default config + admin / permission / server / certificate templates
  azure_ad_system/        Entra ID entities (tenants, roles, users, SPs, …)
  default_ad_system/      Classic on-prem AD entities
  azure_ai/               smartparams Azure OpenAI integration
  generators/             Hybrid v2 generators (domain, tenant, sync_link, user, …)
  hybrid_system/          Hybrid schema registry, invariants, config, bundles
  synthesizer/            Phase-level synthesis (objects, sessions, misconfig, NHI, …)
  experiment_params/      Ready-made parameter presets (secure_*, vul_*, ai_*)
  helpers/, utils/        Names pools, parameter access, DN helpers, …
run.py                    Batch CLI for the hybrid v2 pipeline
bloodhound_exporter.py    Stand-alone BloodHound CE exporter
bloodhound_schemas/       Two files for the types of agent identities and for IsComputer in BloodHound CE
params_template.json      Parameter template for setparams
params_list.xlsx          Parameter documentation
docs/Neo4J_guides.pdf     Neo4j + APOC installation guide
tests/                    Test suites (test_week2.py, test_week3.py, test_regressions.py, test_certificate_services.py,
                          test_cloud_and_agents.py, test_azure_servers.py)
```

## Citing ADSynth

If you use ADSynth, please cite the DSN 2024 paper. A `CITATION.cff` is included, so the **Cite this repository** button on GitHub gives the same reference.

```bibtex
@inproceedings{nguyen2024adsynth,
  title     = {{ADSynth}: Synthesizing Realistic Active Directory Attack Graphs},
  author    = {Nguyen, Nhu Long and Falkner, Nickolas and Nguyen, Hung X.},
  booktitle = {2024 54th Annual IEEE/IFIP International Conference on Dependable Systems and Networks (DSN)},
  pages     = {66--74},
  year      = {2024},
  publisher = {IEEE},
  doi       = {10.1109/DSN58291.2024.00021}
}
```

## Support

Please check and submit  questions and bug reports go in [GitHub issues](https://github.com/AUCyberLab/ADSynth/issues). We will try to reply within two weeks. 

## Acknowledgements

We acknowledge prior work on AD synthesis from DBCreator, ADSimulator, Microsoft, and others. References are inlined at the top of the relevant files.
