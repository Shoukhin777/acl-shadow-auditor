# Created and owned by Shoukhin.
"""Analyze single-rule full containment in an offline first-match ACL."""
import argparse
import ipaddress
import json

def parse_rule(rule):
    if not isinstance(rule,dict):
        raise ValueError("rule must be an object")
    name=rule.get("id")
    if not isinstance(name,str) or not name.strip():
        raise ValueError("rule ID required")
    action=rule.get("action")
    proto=rule.get("protocol")
    if action not in ("allow","deny") or proto not in ("any","tcp","udp","icmp"):
        raise ValueError("invalid action or protocol")
    nets=[]
    for key in ("source","destination"):
        value=rule.get(key)
        if not isinstance(value,str) or "/" not in value or "%" in value:
            raise ValueError("unscoped canonical CIDR required")
        nets.append(ipaddress.ip_network(value,strict=True))
    if nets[0].version!=nets[1].version:
        raise ValueError("mixed address families in rule")
    ports=rule.get("ports")
    if proto in ("tcp","udp"):
        if ports is None:
            ports=[0,65535]
        if not isinstance(ports,list) or len(ports)!=2 or any(type(p) is not int for p in ports) or not 0<=ports[0]<=ports[1]<=65535:
            raise ValueError("invalid inclusive port range")
    elif ports is not None:
        raise ValueError("ports apply only to TCP and UDP")
    return (name,action,proto,nets[0],nets[1],ports)

def covers(earlier,later):
    _,_,ap,asrc,adst,ar=earlier
    _,_,bp,bsrc,bdst,br=later
    if asrc.version!=bsrc.version:
        return False
    if not bsrc.subnet_of(asrc) or not bdst.subnet_of(adst):
        return False
    if ap=="any":
        return True
    if ap!=bp:
        return False
    return ar is None or (br is not None and ar[0]<=br[0]<=br[1]<=ar[1])

def audit(rules):
    if not isinstance(rules,list):
        raise ValueError("rules must be an array")
    parsed=[parse_rule(x) for x in rules]
    if len({r[0] for r in parsed})!=len(parsed):
        raise ValueError("duplicate rule ID")
    findings=[]
    for i,later in enumerate(parsed):
        for earlier in parsed[:i]:
            if covers(earlier,later):
                findings.append({"rule":later[0],"covered_by":earlier[0],
                                 "conflicting_actions":earlier[1]!=later[1]})
                break
    return {"rule_count":len(parsed),"fully_shadowed":findings}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("file")
    a=p.parse_args()
    try:
        with open(a.file,encoding="utf-8") as f:
            x=json.load(f)
        if not isinstance(x,dict):
            raise ValueError("object required")
        print(json.dumps(audit(x.get("rules")),indent=2))
    except (OSError,ValueError):
        p.error("invalid ACL inventory")
if __name__=="__main__":
    main()
