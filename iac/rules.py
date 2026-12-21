"""Regras explícitas para três representações IaC em JSON."""
from collections import Counter
from typing import Any, Dict, Iterable, Tuple

ACL = ("public-read", "public-read-write", "PublicRead", "PublicReadWrite", "WebsiteRead")
ANYWHERE = ("0.0.0.0/0", "::/0")
TF_ACL = ("aws_s3_bucket", "aws_s3_bucket_acl")
TF_SG = ("aws_security_group", "aws_security_group_rule",
         "aws_vpc_security_group_ingress_rule")
TF_DB = ("aws_db_instance", "aws_rds_cluster")
CF_SG = ("AWS::EC2::SecurityGroup", "AWS::EC2::SecurityGroupIngress")
CF_DB = ("AWS::RDS::DBInstance", "AWS::RDS::DBCluster")
WORKLOADS = ("Deployment", "StatefulSet", "DaemonSet", "Job", "ReplicaSet",
             "ReplicationController")


def obj(value: Any) -> dict:
    if not isinstance(value, dict):
        raise ValueError("Objeto esperado.")
    return value


def arr(value: Any) -> list:
    if not isinstance(value, list):
        raise ValueError("Lista esperada.")
    return value


def _open(rule: dict) -> bool:
    for key in ("cidr_ipv4", "cidr_ipv6", "CidrIp", "CidrIpv6"):
        if rule.get(key) in ANYWHERE:
            return True
    for key in ("cidr_blocks", "ipv6_cidr_blocks"):
        values = rule.get(key)
        if values is not None and any(addr in ANYWHERE for addr in arr(values)):
            return True
    return False


def _aws(kind: str, value: dict, counts: Counter, cf: bool) -> bool:
    if kind in (("AWS::S3::Bucket",) if cf else TF_ACL):
        acl = value.get("AccessControl" if cf else "acl")
        if acl in ACL:
            counts["IAC001"] += 1
        elif acl is not None and not isinstance(acl, str):
            counts["inconclusivos"] += 1
        return True
    if kind in (CF_SG if cf else TF_SG):
        if kind in ("AWS::EC2::SecurityGroup", "aws_security_group"):
            rules = value.get("SecurityGroupIngress" if cf else "ingress")
            rules = [] if rules is None else arr(rules)
        elif kind == "aws_security_group_rule" and value.get("type") != "ingress":
            rules = []
        else:
            rules = [value]
        if any(_open(obj(rule)) for rule in rules):
            counts["IAC002"] += 1
        elif any(any(isinstance(v, dict) for v in rule.values()) for rule in rules):
            counts["inconclusivos"] += 1
        return True
    if kind in (CF_DB if cf else TF_DB):
        encrypted = value.get("StorageEncrypted" if cf else "storage_encrypted")
        if encrypted is False:
            counts["IAC004"] += 1
        elif encrypted is not True:
            counts["inconclusivos"] += 1
        return True
    return False


def _tf(data: dict, counts: Counter) -> None:
    version = data.get("format_version")
    if not isinstance(version, str) or version.partition(".")[0] != "1":
        raise ValueError("Versão de plano não suportada.")
    if data.get("complete") is False:
        counts["inconclusivos"] += 1
    for entry in arr(data.get("resource_changes")):
        entry = obj(entry)
        kind = entry.get("type")
        if entry.get("mode") != "managed" or kind not in TF_ACL + TF_SG + TF_DB:
            continue
        change = obj(entry.get("change"))
        actions = arr(change.get("actions"))
        allowed = (["no-op"], ["create"], ["update"], ["delete"], ["delete", "create"],
                   ["create", "delete"])
        if actions not in allowed:
            counts["inconclusivos"] += 1
            continue
        if actions == ["delete"]:
            continue
        counts["recursos"] += 1
        after = change.get("after")
        old = counts["inconclusivos"]
        if after is None:
            counts["inconclusivos"] += 1
        else:
            _aws(kind, obj(after), counts, False)
            unknown = change.get("after_unknown")
            if unknown and counts["inconclusivos"] == old:
                counts["inconclusivos"] += 1


def _cf(data: dict, counts: Counter) -> None:
    for item in obj(data.get("Resources")).values():
        item = obj(item)
        kind = item.get("Type")
        if kind not in ("AWS::S3::Bucket",) + CF_SG + CF_DB:
            continue
        counts["recursos"] += 1
        if "Condition" in item:
            counts["inconclusivos"] += 1
            continue
        props = obj(item.get("Properties", {}))
        # Funções intrínsecas não são avaliadas; defesas efetivas não são inferidas.
        if any(isinstance(key, str) and key.startswith("Fn::") for key in props):
            counts["inconclusivos"] += 1
            continue
        _aws(kind, props, counts, True)


def _kube(data: dict, counts: Counter) -> None:
    docs: Iterable[dict] = arr(data.get("items")) if data.get("kind") == "List" else (data,)
    for item in docs:
        item = obj(item)
        kind = item.get("kind")
        if not isinstance(kind, str) or not isinstance(item.get("apiVersion"), str):
            raise ValueError("Manifesto ou recurso JSON inválido.")
        if kind not in ("Pod", "CronJob") + WORKLOADS:
            continue
        counts["recursos"] += 1
        spec = obj(item.get("spec"))
        if kind == "CronJob":
            spec = obj(obj(spec.get("jobTemplate")).get("spec"))
        if kind != "Pod":
            spec = obj(obj(spec.get("template")).get("spec"))
        for key in ("containers", "initContainers", "ephemeralContainers"):
            for container in arr(spec.get(key, [])):
                ctx = obj(obj(container).get("securityContext", {}))
                flag = ctx.get("privileged", False)
                if type(flag) is not bool:
                    raise ValueError("Modo privilegiado deve ser booleano.")
                counts["IAC003"] += int(flag)


def analyze(kind: str, value: Any) -> Dict[str, int]:
    """Analisa um documento, retornando só chaves fixas e contagens."""
    counts: Counter = Counter()
    handlers = {"terraform-plan": _tf, "cloudformation": _cf, "kubernetes": _kube}
    if kind not in handlers:
        raise ValueError("Formato inesperado.")
    handlers[kind](obj(value), counts)
    return dict(counts)


RULE_IDS: Tuple[str, ...] = ("IAC001", "IAC002", "IAC003", "IAC004")
