"""Operational commands: python -m app.cli {retention,verify-audit,create-owner}."""
import argparse
import getpass
import json
import sys

from fastapi import HTTPException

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
    args = p.parse_args(argv)

    with session_factory()() as db:
        if args.cmd == "retention":
            print(json.dumps(retention.purge(db, get_settings())))
        elif args.cmd == "verify-audit":
            result = audit.verify_chain(db)
            print(json.dumps(result))
            return 0 if result["valid"] else 2
        elif args.cmd == "create-owner":
            pw = getpass.getpass("Password: ")
            try:
                validate_password_strength(pw, args.email)
            except HTTPException as e:
                print(e.detail, file=sys.stderr)
                return 1
            org = Organisation(name=args.org, slug=slugify(args.org))
            db.add(org)
            db.flush()
            u = User(organisation_id=org.id, email=args.email.lower(), password_hash=hash_password(pw), role="owner")
            db.add(u)
            db.flush()
            audit.record(db, action="user.bootstrap_owner", actor_type="system", organisation_id=org.id,
                         target_type="user", target_id=u.id)
            db.commit()
            print(json.dumps({"organisation_id": str(org.id), "user_id": str(u.id)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
