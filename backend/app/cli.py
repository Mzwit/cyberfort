"""Operational commands: python -m app.cli
{retention,verify-audit,create-owner,intel-sync,intel-match,intel-scheduler,content-publish,
model-register,model-approve,android-rules}."""
import argparse
import getpass
import json
import os
import sys
import time
from pathlib import Path

from fastapi import HTTPException
from sqlalchemy import select

from app.core.config import get_settings
from app.core.db import session_factory
from app.core.security import hash_password
from app.models import Organisation, User
from app.services import audit, retention
from app.services.auth import slugify, validate_password_strength


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="cyberfort")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("retention", help="purge data past its retention period")
    sub.add_parser("verify-audit", help="verify the audit log hash chain")
    co = sub.add_parser("create-owner", help="bootstrap an organisation and owner account")
    co.add_argument("--org", required=True)
    co.add_argument("--email", required=True)
    co.add_argument("--if-empty", action="store_true",
                    help="do nothing if any user exists (for hosts that run this on every start)")
    co.add_argument("--password-env", metavar="VAR",
                    help="read the password from this environment variable instead of prompting")
    sub.add_parser("ensure-consumer-org", help="make sure CYBERFORT_CONSUMER_ORG_SLUG names an organisation "
                   "(renames the only one, or creates it) so the public download can self-enrol")
    isync = sub.add_parser("intel-sync", help="synchronise vulnerability feeds")
    isync.add_argument("source", choices=["nvd", "kev", "epss", "android", "msrc", "all"])
    sub.add_parser("intel-match", help="re-assess all active devices against the CVE database")
    sched = sub.add_parser("intel-scheduler", help="run feed syncs and matching on a fixed schedule (foreground)")
    sched.add_argument("--once", action="store_true", help="run every due job once and exit")
    pub = sub.add_parser("content-publish", help="verify and register a signed content package")
    pub.add_argument("--file", required=True, type=Path)
    pub.add_argument("--url", required=True, help="https URL the agents download the package from")
    pub.add_argument("--platform", choices=["windows", "android"])
    pub.add_argument("--rollout", type=int, default=0, help="percent of devices (0 = staged only)")
    mr = sub.add_parser("model-register", help="record an ML training run (report.json + model.json) in ai_models")
    mr.add_argument("--run-dir", required=True, type=Path)
    ma = sub.add_parser("model-approve", help="owner sign-off for a validated model (required before publishing)")
    ma.add_argument("--id", required=True)
    ma.add_argument("--approver-email", required=True)
    ar = sub.add_parser("android-rules", help="write the content for the Android cve_rules package (sign offline)")
    ar.add_argument("--out", required=True, type=Path)
    args = p.parse_args(argv)
    if args.cmd == "intel-scheduler":
        return _scheduler(args.once)

    with session_factory()() as db:
        if args.cmd == "retention":
            print(json.dumps(retention.purge(db, get_settings())))
        elif args.cmd == "verify-audit":
            result = audit.verify_chain(db)
            print(json.dumps(result))
            return 0 if result["valid"] else 2
        elif args.cmd == "create-owner":
            if args.if_empty and db.execute(select(User.id).limit(1)).first():
                print(json.dumps({"skipped": "users already exist"}))
                return 0
            pw = os.environ.get(args.password_env, "") if args.password_env else getpass.getpass("Password: ")
            try:
                validate_password_strength(pw, args.email)
            except HTTPException as e:
                print(e.detail, file=sys.stderr)
                return 1
            consumer = get_settings().consumer_org_slug
            taken = consumer and db.scalar(select(Organisation.id).where(Organisation.slug == consumer))
            org = Organisation(name=args.org, slug=consumer if consumer and not taken else slugify(args.org))
            db.add(org)
            db.flush()
            u = User(organisation_id=org.id, email=args.email.lower(), password_hash=hash_password(pw), role="owner")
            db.add(u)
            db.flush()
            audit.record(db, action="user.bootstrap_owner", actor_type="system", organisation_id=org.id,
                         target_type="user", target_id=u.id)
            db.commit()
            print(json.dumps({"organisation_id": str(org.id), "user_id": str(u.id)}))
        elif args.cmd == "ensure-consumer-org":
            print(json.dumps(_ensure_consumer_org(db)))
        elif args.cmd == "intel-sync":
            from app.intel import sync
            jobs = {"kev": sync.sync_kev, "nvd": sync.sync_nvd, "epss": sync.sync_epss, "android": sync.sync_android,
                    "msrc": sync.sync_msrc}
            for name in (["kev", "nvd", "msrc", "android", "epss"] if args.source == "all" else [args.source]):
                print(json.dumps({name: jobs[name](db, get_settings())}, default=str))
        elif args.cmd == "intel-match":
            from app.intel import sync
            print(json.dumps(sync.match_all(db, get_settings())))
        elif args.cmd == "content-publish":
            from app.intel import content
            try:
                pkg = content.verify(args.file.read_bytes(), get_settings().content_public_keys)
                row = content.register(db, pkg, args.url, args.platform, max(0, min(100, args.rollout)))
            except content.PackageRejected as e:
                print(f"rejected: {e}", file=sys.stderr)
                return 1
            audit.record(db, action="content.published", actor_type="system", target_type="update_package",
                         target_id=row.id, details={"component": row.component, "version": row.version,
                                                    "channel": row.channel, "rollout": row.rollout_percent})
            db.commit()
            print(json.dumps({"id": str(row.id), "component": row.component, "version": row.version, "status": row.status}))
        elif args.cmd in ("model-register", "model-approve"):
            import uuid

            from app.services import model_registry as reg
            try:
                if args.cmd == "model-register":
                    report = json.loads((args.run_dir / "report.json").read_text())
                    row = reg.register(db, report, (args.run_dir / "model.json").read_text())
                    action, actor_id = "ml_model.registered", None
                else:
                    approver = db.scalar(select(User).where(User.email == args.approver_email.lower()))
                    if approver is None:
                        raise reg.ModelRegistryError("approver not found")
                    row = reg.approve(db, uuid.UUID(args.id), approver)
                    action, actor_id = "ml_model.approved", approver.id
            except (reg.ModelRegistryError, KeyError, ValueError) as e:
                print(f"rejected: {e}", file=sys.stderr)
                return 1
            audit.record(db, action=action, actor_type="user" if actor_id else "system", actor_id=actor_id,
                         target_type="ai_model", target_id=row.id,
                         details={"name": row.name, "status": row.status, "sha256": row.artifact_sha256})
            db.commit()
            print(json.dumps({"id": str(row.id), "name": row.name, "status": row.status}))
        elif args.cmd == "android-rules":
            from app.intel import content
            args.out.write_text(content.android_rules_content(db))
            print(json.dumps({"written": str(args.out), "bytes": args.out.stat().st_size}))
    return 0


# Feed cadence from docs/architecture/06-cve-workflow.md.
_SCHEDULE = [("kev", 24 * 3600), ("nvd", 2 * 3600), ("android", 24 * 3600), ("msrc", 6 * 3600), ("epss", 24 * 3600), ("match", 2 * 3600)]


def _scheduler(once: bool) -> int:
    from app.intel import sync
    last: dict[str, float] = {}
    jobs = {"kev": sync.sync_kev, "nvd": sync.sync_nvd, "epss": sync.sync_epss, "android": sync.sync_android,
            "msrc": sync.sync_msrc, "match": sync.match_all}
    while True:
        for name, every in _SCHEDULE:
            if time.monotonic() - last.get(name, -1e12) < every:
                continue
            with session_factory()() as db:
                try:
                    print(json.dumps({name: jobs[name](db, get_settings())}, default=str), flush=True)
                except Exception as e:  # noqa: BLE001 - one failing feed must not stop the others
                    print(json.dumps({name: {"error": str(e)[:500]}}), flush=True)
            last[name] = time.monotonic()
        if once:
            return 0
        time.sleep(60)


def _ensure_consumer_org(db) -> dict:
    """Older owner bootstraps gave the organisation a random slug, so the consumer slug matched nothing and
    every self-enrolment answered 404. A single-organisation install adopts the consumer slug; otherwise a
    separate consumer organisation is created."""
    slug = get_settings().consumer_org_slug
    if not slug:
        return {"skipped": "CYBERFORT_CONSUMER_ORG_SLUG not set"}
    if db.scalar(select(Organisation.id).where(Organisation.slug == slug)):
        return {"ok": "exists", "slug": slug}
    orgs = list(db.scalars(select(Organisation).limit(2)))
    if len(orgs) == 1:
        orgs[0].slug = slug
        action = "renamed"
    else:
        db.add(Organisation(name=slug.upper(), slug=slug))
        action = "created"
    audit.record(db, action="organisation.consumer_slug", actor_type="system", target_type="organisation",
                 target_id=slug, details={"action": action})
    db.commit()
    return {"ok": action, "slug": slug}


if __name__ == "__main__":
    sys.exit(main())
