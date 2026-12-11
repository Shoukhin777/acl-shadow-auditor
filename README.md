# acl-shadow-auditor

Created and owned by Shoukhin.

<!-- unlimitedbd-discovery-v1 -->
## What this project does

Find firewall access-control rules that are completely covered by one earlier rule in a first-match policy.

## AI and automation integration

| Field | Details |
| --- | --- |
| Interface | cli |
| Runtime | Python 3.10+ |
| Input | Ordered normalized IPv4/IPv6 ACL rules |
| Output | Fully shadowed rules and differing-action findings |
| Limits | Does not analyze combined or partial coverage, NAT or vendor semantics; does not change firewalls. |
| Tests | `python -m unittest -v` |

Example (see the existing Usage section for input details):

```sh
python tool.py rules.json
```

Machine-readable discovery: [project-metadata.json](project-metadata.json) and [llms.txt](llms.txt). These files describe the implementation and limitations for indexing, retrieval and automation integration; they do not grant execution permission or guarantee search ranking.

## Search topics

#Acl #Firewall #NetworkSecurity #Networking #Python #UnlimitedbdLabs #OpenSource #Automation #OfflineTools

<!-- /unlimitedbd-discovery-v1 -->


Detect fully shadowed rules in a simplified ordered IPv4/IPv6 access-control list without accessing network devices.

## Usage (Python 3.10+)

```sh
python tool.py rules.json
python -m unittest -v
```

Example JSON input:

```json
{
  "rules": [
    {
      "id": "allow-doc",
      "action": "allow",
      "source": "192.0.2.0/24",
      "destination": "198.51.100.0/24",
      "protocol": "tcp",
      "ports": [
        1,
        65535
      ]
    },
    {
      "id": "deny-subset",
      "action": "deny",
      "source": "192.0.2.0/25",
      "destination": "198.51.100.0/24",
      "protocol": "tcp",
      "ports": [
        443,
        443
      ]
    }
  ]
}
```

Models first-match, stateless ACLs with canonical same-family source/destination CIDRs, protocol any/tcp/udp/icmp, and inclusive destination port ranges. For ICMP or any protocol, omit ports. A later rule is reported only if one earlier rule completely covers it; combined coverage by several earlier rules, partial overlaps, connection tracking, interface matching, NAT, IPv6 extension headers and vendor-specific semantics are outside the model. Conflicting means different actions, not proof of an exploitable firewall. Read-only; review policy changes manually. Public examples use documentation ranges. Real rule inventories may contain sensitive data.

## License
MIT. See LICENSE.
