# acl-shadow-auditor

Created and owned by Shoukhin.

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
