"""CLI: mask / restore / serve.

    massaraksh mask "Иван Петров, ivan@example.com, +7 916 123-45-67"
    massaraksh restore "[[PERSON_7f3a9c]] написал на [[EMAIL_1b2c3d]]" --session s1
    massaraksh serve --port 8090 --upstream https://api.deepseek.com/v1
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from .mask import mask_text, restore_text
from .vault import Vault


def _vault() -> Vault:
    return Vault(key=os.environ.get("MASSARAKSH_VAULT_KEY"),
                 db_path=os.environ.get("MASSARAKSH_VAULT_DB") or None)


def cmd_mask(args: argparse.Namespace) -> int:
    vault = _vault()
    res = mask_text(args.text, args.session, vault, use_ner=not args.no_ner,
                    language=args.lang)
    if args.json:
        print(json.dumps({"text": res.text,
                          "entities": [{"type": e.type, "start": e.start, "end": e.end}
                                       for e in res.entities]}, ensure_ascii=False, indent=2))
    else:
        print(res.text)
        print(f"--- заменено сущностей: {res.count}", file=sys.stderr)
    return 0


def cmd_restore(args: argparse.Namespace) -> int:
    vault = _vault()
    print(restore_text(args.text, args.session, vault))
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    os.environ.setdefault("MASSARAKSH_UPSTREAM", args.upstream)
    os.environ.setdefault("MASSARAKSH_NER", "0" if args.no_ner else "1")
    os.environ.setdefault("MASSARAKSH_LANG", args.lang)
    import uvicorn
    uvicorn.run("massaraksh.proxy:app", host=args.host, port=args.port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="massaraksh", description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_mask = sub.add_parser("mask", help="обезличить текст")
    p_mask.add_argument("text")
    p_mask.add_argument("--session", default="cli")
    p_mask.add_argument("--no-ner", action="store_true")
    p_mask.add_argument("--lang", default=os.environ.get("MASSARAKSH_LANG", "ru"))
    p_mask.add_argument("--json", action="store_true")
    p_mask.set_defaults(func=cmd_mask)

    p_rest = sub.add_parser("restore", help="вернуть значения")
    p_rest.add_argument("text")
    p_rest.add_argument("--session", default="cli")
    p_rest.set_defaults(func=cmd_restore)

    p_serve = sub.add_parser("serve", help="запустить прокси")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8090)
    p_serve.add_argument("--upstream", default=os.environ.get("MASSARAKSH_UPSTREAM",
                                                              "https://api.openai.com/v1"))
    p_serve.add_argument("--no-ner", action="store_true")
    p_serve.add_argument("--lang", default=os.environ.get("MASSARAKSH_LANG", "ru"))
    p_serve.set_defaults(func=cmd_serve)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
