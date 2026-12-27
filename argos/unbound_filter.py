"""Runs inside unbound (python-script) when a group blocks by expression. Written by ARGOS, with patterns.json beside it.

unbound keeps one cache for everybody, so a name that some group blocks is never stored: each question comes here and is
answered for the client that asked. The expressions are RE2, whose time is linear: none can hold the DNS.
shortcut: a blocked client that asks for the same name in the same instant as an allowed one gets its answer; unbound joins the
two questions. Make them unique if that ever matters."""
import ipaddress
import json
from functools import lru_cache

FILE = "/var/lib/argos/lists/patterns.json"
PROBE = "expressions.argos.arpa"                     # exists only while the expressions are in force
DATA = {"groups": {}, "nets": []}                    # {id: (expression, allowed names)}, [(network, id)], smallest network first
ZERO = False


def expression(patterns):
    """One RE2 for all of them, or None without patterns. Raises re2.error or ImportError."""
    if not patterns:
        return None
    import re2
    options = re2.Options()
    options.case_sensitive, options.log_errors = False, False
    return re2.compile("|".join(f"(?:{p})" for p in patterns), options)


def allowed(name, names):
    parts = name.split(".")
    return any(".".join(parts[i:]) in names for i in range(len(parts)))


@lru_cache(4096)
def group(client):
    ip = ipaddress.ip_address(client)
    return next((g for net, g in DATA["nets"] if ip in net), None)


@lru_cache(4096)
def blockers(name):
    """The groups that block this name."""
    return frozenset(g for g, (e, names) in DATA["groups"].items() if e.search(name) and not allowed(name, names))


def init_standard(id, env):                          # noqa: A002  the name unbound calls
    global ZERO
    try:
        with open(FILE) as f:
            doc = json.load(f)
        DATA["groups"] = {g: (expression(x["patterns"]), frozenset(x["allowed"])) for g, x in doc["groups"].items()}
        nets = [(ipaddress.ip_network(n), g) for n, g in doc["nets"]]
        DATA["nets"] = sorted(nets, key=lambda x: -x[0].prefixlen)
        ZERO = doc["zero"]
    except Exception as e:                           # the rest of the filter, and the DNS itself, must go on
        DATA["groups"] = {}
        log_err(f"argos patterns: {type(e).__name__} {e}")            # noqa: F821
    return True


def deinit(id):                                      # noqa: A002
    return True


def inform_super(id, qstate, superqstate, qdata):    # noqa: A002
    return True


def answer(id, qstate, address=None):                # noqa: A002
    """NOERROR with this address or with nothing. Without a message unbound would say SERVFAIL."""
    m = DNSMessage(qstate.qinfo.qname_str, qstate.qinfo.qtype, RR_CLASS_IN, PKT_QR | PKT_RA)                # noqa: F821
    if address:
        m.answer.append(f"{qstate.qinfo.qname_str} 60 IN {address}")
    m.set_return_msg(qstate)
    qstate.return_rcode = RCODE_NOERROR                                                            # noqa: F821
    qstate.ext_state[id] = MODULE_FINISHED                                                         # noqa: F821


def operate(id, event, qstate, qdata):               # noqa: A002
    # unbound puts these names in the script: MODULE_*, RCODE_*, RR_TYPE_*, DNSMessage
    if event in (MODULE_EVENT_NEW, MODULE_EVENT_PASS):                                             # noqa: F821
        name = qstate.qinfo.qname_str.rstrip(".").lower()
        if name == PROBE and DATA["groups"]:
            qstate.no_cache_store = 1
            answer(id, qstate)
            return True
        who = blockers(name) if DATA["groups"] else ()
        if who:
            qstate.no_cache_store = 1
            r = qstate.mesh_info.reply_list
            if r and r.query_reply and group(r.query_reply.addr) in who:
                if ZERO:
                    answer(id, qstate, {RR_TYPE_A: "A 0.0.0.0", RR_TYPE_AAAA: "AAAA ::"}.get(qstate.qinfo.qtype))      # noqa: F821
                else:
                    qstate.return_rcode = RCODE_NXDOMAIN                                           # noqa: F821
                    qstate.ext_state[id] = MODULE_FINISHED                                         # noqa: F821
                return True
        qstate.ext_state[id] = MODULE_WAIT_MODULE                                                  # noqa: F821
    elif event == MODULE_EVENT_MODDONE:                                                            # noqa: F821
        qstate.ext_state[id] = MODULE_FINISHED                                                     # noqa: F821
    else:
        qstate.ext_state[id] = MODULE_ERROR                                                        # noqa: F821
    return True
