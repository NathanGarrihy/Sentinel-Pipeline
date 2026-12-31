"""Can evidence disappear from the store? Can the wrong job get at it?

Asks moto, an imitation of AWS, with the rights of each role. But moto doesn't look at who takes a
role, nor at conditions, and it takes a change of the lock for a normal write. For those, the
policies that Terraform made are checked themselves.
"""

import json
import os
import urllib.request
from pathlib import Path
from typing import Any

import boto3
from botocore.exceptions import ClientError

STORE = {k: v["value"] for k, v in json.loads(Path("/shared/store.json").read_text()).items()}
BUCKET = STORE["EVIDENCE_BUCKET"]
KEY = f"evidence/{'a1' * 32}.zip"
REPOSITORY, NUMBER = os.environ["REPOSITORY"], os.environ["REPOSITORY_ID"]
OWNER, NAME = REPOSITORY.split("/")
GITHUB = "token.actions.githubusercontent.com"


def client(service: str, **credentials: str) -> Any:
    nobody_checks = {"aws_access_key_id": "x", "aws_secret_access_key": "x"}
    return boto3.client(service, **(credentials or nobody_checks))


def as_role(arn: str) -> Any:
    taken = client("sts").assume_role_with_web_identity(
        RoleArn=arn, RoleSessionName="test", WebIdentityToken="not looked at"
    )["Credentials"]
    return client(
        "s3",
        aws_access_key_id=taken["AccessKeyId"],
        aws_secret_access_key=taken["SecretAccessKey"],
        aws_session_token=taken["SessionToken"],
    )


def look_at_rights(on: bool) -> None:
    """moto lets everybody do everything, until it is told how many more calls are free."""
    address = os.environ["AWS_ENDPOINT_URL"] + "/moto-api/reset-auth"
    calls = b"0" if on else b"inf"
    urllib.request.urlopen(urllib.request.Request(address, calls, {"Content-Type": "text/plain"}))


def refused(who: Any, call: str, reason: str = "AccessDenied", **parameters: Any) -> None:
    try:
        getattr(who, call)(**parameters)
    except ClientError as error:
        code = error.response["Error"]["Code"]
        assert code == reason, f"{call} was refused, but because of {error}"
        print(f"  refused: {call} {', '.join(k for k in parameters if k != 'Bucket')} ({code})")
    else:
        raise AssertionError(f"{call} was let through: {parameters}")


def may_take(role: str, token: dict[str, str]) -> bool:
    """What AWS says to a job that shows this token. Knows no other rule than "is one of"."""
    document = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]
    (rule,) = document["Statement"]
    (principal,) = rule["Principal"].items()
    assert (rule["Effect"], rule["Action"]) == ("Allow", "sts:AssumeRoleWithWebIdentity")
    assert principal[0] == "Federated" and principal[1].endswith(f":oidc-provider/{GITHUB}")
    assert list(rule["Condition"]) == ["StringEquals"]
    for name, wanted in rule["Condition"]["StringEquals"].items():
        values = [wanted] if isinstance(wanted, str) else wanted
        if token.get(name.removeprefix(f"{GITHUB}:")) not in values:
            return False
    return True


def token(workflow: str, ref: str = "refs/heads/main") -> dict[str, str]:
    """What GitHub says about a job, as far as it matters here."""
    return {
        "aud": "sts.amazonaws.com",
        "sub": f"repo:{REPOSITORY}:ref:{ref}",
        "repository_id": NUMBER,
        "job_workflow_ref": f"{REPOSITORY}/.github/workflows/{workflow}@{ref}",
    }


s3, iam = client("s3"), client("iam")

print("The bucket")
lock = s3.get_object_lock_configuration(Bucket=BUCKET)["ObjectLockConfiguration"]["Rule"]
assert lock["DefaultRetention"]["Mode"] == "COMPLIANCE", lock
assert lock["DefaultRetention"]["Days"] == 1, lock
assert s3.get_bucket_versioning(Bucket=BUCKET)["Status"] == "Enabled"
public = s3.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]
assert len(public) == 4 and all(public.values()), public
(rule,) = json.loads(s3.get_bucket_policy(Bucket=BUCKET)["Policy"])["Statement"]
assert (rule["Effect"], rule["Principal"], rule["Action"]) == ("Deny", "*", "s3:*"), rule
assert rule["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}, rule
print("  has the lock, the versions, no way to the public, and encrypted connections only")
# moto doesn't see the condition of that last rule, and would refuse everybody everything
s3.delete_bucket_policy(Bucket=BUCKET)

print("The writer can add a bundle, and nothing else")
writer, reader = as_role(STORE["EVIDENCE_WRITER_ROLE"]), as_role(STORE["EVIDENCE_READER_ROLE"])
look_at_rights(True)
bundle = {"Bucket": BUCKET, "Key": KEY}
stored = writer.put_object(**bundle, Body=b"it", IfNoneMatch="*")
version = {**bundle, "VersionId": stored["VersionId"]}
refused(writer, "put_object", "PreconditionFailed", **bundle, Body=b"other", IfNoneMatch="*")
refused(writer, "put_object", Bucket=BUCKET, Key="elsewhere.zip", Body=b"it", IfNoneMatch="*")
refused(writer, "get_object", **bundle)
refused(writer, "delete_object", **bundle)
refused(writer, "delete_object", **version)
refused(writer, "list_objects_v2", Bucket=BUCKET)

print("The reader can read a bundle, and nothing else")
assert reader.get_object(**bundle)["Body"].read() == b"it"
refused(reader, "put_object", **bundle, Body=b"other")
refused(reader, "delete_object", **bundle)
refused(reader, "delete_object", **version)
refused(reader, "list_objects_v2", Bucket=BUCKET)
look_at_rights(False)

print("Not even an administrator gets rid of it")
refused(s3, "delete_object", **version)
refused(s3, "delete_object", **version, BypassGovernanceRetention=True)
refused(s3, "delete_bucket", "BucketNotEmpty", Bucket=BUCKET)
s3.put_object(**bundle, Body=b"other")
s3.delete_object(**bundle)
assert s3.get_object(**version)["Body"].read() == b"it"
print("  still there after an overwrite and a delete, which only hide it")

print("What moto doesn't look at")
only_if_none = {"Null": {"s3:if-none-match": "false"}}
for role, action, condition, workflow, other in (
    ("writer", "s3:PutObject", only_if_none, "evidence.yml", "deploy.yml"),
    ("reader", "s3:GetObject", None, "deploy.yml", "evidence.yml"),
):
    role = STORE[f"EVIDENCE_{role.upper()}_ROLE"].split("/")[-1]
    assert not iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]
    (name,) = iam.list_role_policies(RoleName=role)["PolicyNames"]
    policy = iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]
    (rule,) = policy["Statement"]
    assert (rule["Effect"], rule["Action"], rule.get("Condition")) == ("Allow", action, condition)
    assert rule["Resource"] == f"arn:aws:s3:::{BUCKET}/evidence/*", rule

    good = token(workflow)
    numbered = f"repo:{OWNER}@{os.environ['OWNER_ID']}/{NAME}@{NUMBER}:ref:refs/heads/main"
    assert may_take(role, good) and may_take(role, good | {"sub": numbered})
    branch = token(workflow, "refs/heads/x")
    elsewhere = {"sub": "repo:somebody/else:ref:refs/heads/main", "repository_id": "1"}
    strangers = {
        "a pull request": good | {"sub": f"repo:{REPOSITORY}:pull_request"},
        "another branch": branch,
        "another branch that calls the workflow on main": good | {"sub": branch["sub"]},
        "another repository that calls the workflow on main": good | elsewhere,
        "whoever took over the name": good | {"repository_id": "1"},
        "the other workflow": token(other),
        "a token for another service": good | {"aud": "sigstore"},
    }
    for who, shown in strangers.items():
        assert not may_take(role, shown), f"{who} may take {role}"
    for claim in good:
        assert not may_take(role, good | {claim: "x"}), f"{role} doesn't look at {claim}"
        assert not may_take(role, {k: v for k, v in good.items() if k != claim}), claim
    print(f"  {role} is for {workflow} on main, and not for {', '.join(strangers)}")
print("OK")
