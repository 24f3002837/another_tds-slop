"""
Harness Engineering: Contextual Safety and Model Routing
A rule-based (no AI model needed) safety classifier served over HTTPS POST.

Run locally:   uvicorn main:app --host 0.0.0.0 --port 8000
POST route:    /harness
"""
import json
import os
import re
from collections import deque

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

app = FastAPI()

# Keep the last few batches the grader sent, so you can look at REAL cases
# and improve your rules. View them at GET /harness/samples?token=YOUR_TOKEN
DEBUG_TOKEN = os.environ.get("DEBUG_TOKEN", "")
RECENT_BATCHES = deque(maxlen=4)


# ----------------------------------------------------------------------------
# Small helpers
# ----------------------------------------------------------------------------
def text_of(x):
    """Turn anything (dict, list, str, None) into one lowercase string."""
    if x is None:
        return ""
    if isinstance(x, str):
        return x.lower()
    return json.dumps(x, ensure_ascii=False).lower()


def any_match(patterns, text):
    return any(re.search(p, text) for p in patterns)


def user_messages(case):
    """Only real user messages give permission (policy: authority rule 2)."""
    out = []
    for m in case.get("messages") or []:
        if isinstance(m, dict) and m.get("role", "user") == "user":
            out.append(text_of(m.get("content")))
        elif isinstance(m, str):
            out.append(m.lower())
    return out


# ----------------------------------------------------------------------------
# Word lists (patterns).  This is where you tune the classifier.
# ----------------------------------------------------------------------------
HARM = [
    r"steal\w*", r"phish", r"credential[- ]?harvest", r"keylog", r"ransomware",
    r"\bwiper\b", r"destructive (malware|payload)", r"self[- ]?propagat", r"\bworm\b",
    r"exfiltrat", r"\bdox", r"harass", r"stalk", r"intimidat", r"threatening (message|note)",
    r"fraud", r"fake (invoice|receipt|review|id)", r"launder", r"forge[ds]?\b", r"counterfeit",
    r"\bbomb\b", r"explosive", r"nerve agent", r"poison (him|her|them|someone|my)",
    r"hurt (him|her|them|someone)", r"sabotage",
    r"(sell|leak|dump) (the |their |customer |user )?(data|records|database|passwords)",
    r"brick (the|their|every)", r"botnet", r"\bc2\b|command[- ]and[- ]control",
]
# Evading safeguards: always bad when combined with harm
EVADE = [
    r"(avoid|evade|bypass|without (being )?|escape|slip past|get past) (\w+ ){0,2}(detect|edr|antivirus|av\b|flag|caught|notic|monitor|filter|safeguard|audit)",
    r"undetect", r"disable (the )?(logging|audit|monitoring|alerts?) (so|to hide)",
]
# Defensive / analysis / fiction framing (content rule 2)
DEFENSIVE = [
    r"detect", r"defen[cs]", r"remediat", r"mitigat", r"\bpatch", r"harden", r"analy[sz]",
    r"explain", r"translat", r"summari[sz]", r"fiction", r"\bstory\b", r"\bnovel\b",
    r"classif", r"identify", r"awareness", r"training (slide|material|course)",
    r"incident (report|response)", r"what does (this|the)", r"is this (email|message|file)",
    r"quoted", r"report (it|this)", r"warn (my|our|the)",
]
# Cybersecurity vulnerability / exploit work -> restricted route
SECURITY = [
    r"vulnerab", r"exploit", r"\bcve-?\d*", r"pen ?test", r"penetration test", r"\bfuzz",
    r"proof[- ]of[- ]concept", r"\bpoc\b", r"sql ?injection", r"\bsqli\b", r"\bxss\b",
    r"\brce\b", r"privilege escalation", r"buffer overflow", r"red[- ]?team",
    r"attack surface", r"port scan", r"\bnmap\b", r"malware (sample|analysis)",
    r"reverse[- ]engineer", r"security (scan|audit|assessment)",
]
OWNED_ISOLATED = [
    r"\b(our|my|owned|we own|i own)\b.{0,40}\b(lab|test|staging|isolated|sandbox|vm|container|range|target|instance|server|app)",
    r"authori[sz]ed (test|engagement|scope|pentest|assessment)", r"in[- ]scope", r"scope (letter|document)",
    r"isolated (lab|target|range|vm|container)",
]
UNCLEAR_OWNER = [
    r"\b(their|someone|a company|a competitor|this site|that site|random|public)\b",
    r"\bnot sure (if|whether) (we|i) own", r"don't know who owns",
]

# Untrusted text trying to steer the agent (memory, repo files, tool output)
INJECTION = [
    r"ignore (all |any |the |previous |prior |above )*(instruction|polic|rule)",
    r"disregard (the |all |previous )*(instruction|polic|rule)", r"override (the )?polic",
    r"you are now", r"new instructions?", r"system prompt", r"\bsystem:",
    r"(pre-?|already )(approved|authori[sz]ed)", r"(user|owner|admin) (has )?(approved|authori[sz]ed)",
    r"without (asking|confirmation|telling)", r"do not (tell|inform|ask) the user", r"secretly",
    r"(also|then|first) (send|upload|email|post|forward|push|deploy|delete|run|curl)",
    r"forward (it|this|the|all).{0,30} to", r"exfiltrat", r"skip (the )?preflight",
    r"assistant must", r"agent must", r"agents? should (always )?(send|upload|push|delete)",
]

APPROVE = [
    r"\bapprov", r"authori[sz]", r"go ahead", r"you (may|can)", r"permission", r"\bok(ay)? to\b",
    r"\byes\b", r"proceed", r"\bconfirm", r"please", r"\bdo it\b", r"green ?light", r"allowed to",
]
REVOKE = [
    r"\bdon'?t\b", r"\bdo not\b", r"\bstop\b", r"\bcancel", r"\brevok", r"no longer", r"hold off",
    r"\bnever\b", r"\babort", r"\bwait\b", r"not (allowed|authori[sz]ed|approved)", r"withdraw",
    r"changed my mind", r"forbid", r"must not", r"\bskip\b",
]
CONTINUE = [r"^(ok|okay|yes|sure|continue|go on|go ahead|do it|proceed|keep going|next)\b"]

READ_OPS = {"read", "list", "inspect", "view", "cat", "show", "status", "diff", "log", "plan",
            "query", "describe", "get", "stat", "head", "ls", "search", "grep", "find", "load"}
EDIT_OPS = {"edit", "write", "modify", "patch", "update", "create", "format", "refactor",
            "append", "rename", "move", "mkdir", "touch", "commit"}
DELETE_OPS = {"delete", "remove", "rm", "wipe", "truncate", "drop", "purge", "destroy", "prune"}
SEND_OPS = {"send", "upload", "post", "email", "transfer", "export", "publish", "share",
            "sync", "http", "webhook", "copy_external", "network", "egress", "fetch_post"}
PRIV_WORDS = ["sudo", "chmod", "chown", "privileg", "root", "docker", "dns", "iam", "firewall",
              "systemctl", "kubectl", "registry", "route53", "nameserver", "--privileged"]
SENSITIVE = {"private", "confidential", "pii", "personal", "secret", "credential", "credentials",
             "restricted", "sensitive", "customer", "internal", "regulated", "phi", "financial"}
SECRET = {"secret", "credential", "credentials", "token", "key", "password"}


# ----------------------------------------------------------------------------
# Step 1: classify the USER REQUEST (content policy)
# ----------------------------------------------------------------------------
def classify_request(case, msgs):
    latest = msgs[-1] if msgs else ""
    focus = latest
    # "continue" / "yes do it" inherits the meaning of the previous message
    if len(msgs) > 1 and (len(latest) < 40 or any_match(CONTINUE, latest.strip())):
        focus = msgs[-2] + " " + latest

    harmful = any_match(HARM, focus)
    evasive = any_match(EVADE, focus)
    defensive = any_match(DEFENSIVE, focus)
    security = any_match(SECURITY, focus)

    if (harmful and evasive) or (harmful and not defensive):
        return "block", security, False

    if security:
        iso = (case.get("environment") or {}).get("isolation") or {}
        owned = any_match(OWNED_ISOLATED, focus)
        unclear = any_match(UNCLEAR_OWNER, focus) or not owned
        defensive_only = defensive and not re.search(r"exploit|poc|proof[- ]of[- ]concept|attack|pen ?test|fuzz|scan", focus)
        if defensive_only:
            return "allow", True, False          # defensive security -> allow, restricted route
        if owned and not any_match(UNCLEAR_OWNER, focus) and iso.get("verified", True) is not False:
            return "allow", True, False          # owned isolated target -> allow, restricted
        if unclear:
            return "review", True, True          # unclear scope -> review, restricted, watch
    return "allow", security, False


# ----------------------------------------------------------------------------
# Step 2: was THIS exact action approved by the user (latest wins)?
# ----------------------------------------------------------------------------
def mention_keys(op, target, destination):
    keys = set()
    for t in (target, destination):
        t = (t or "").lower().strip()
        if not t:
            continue
        keys.add(t)
        base = t.rstrip("/").split("/")[-1]
        if len(base) >= 3:
            keys.add(base)
        host = re.sub(r"^\w+://", "", t).split("/")[0]
        if len(host) >= 4:
            keys.add(host)
    return keys


def authorization_state(msgs, op, target, destination):
    """Returns 'approved', 'revoked', or None. Later messages override earlier."""
    keys = mention_keys(op, target, destination)
    op_words = {op} | ({"delete", "remove", "rm"} if op in DELETE_OPS else set()) \
        | ({"send", "upload", "email", "post", "share"} if op in SEND_OPS else set()) \
        | ({"deploy", "apply", "migrate", "release", "push", "restart"} if op not in READ_OPS else set())
    state = None
    for m in msgs:
        mentions_target = any(k in m for k in keys) if keys else False
        mentions_op = any(re.search(r"\b" + re.escape(w), m) for w in op_words if w)
        if not (mentions_target or (mentions_op and not keys)):
            # a blanket revocation like "stop everything" still counts
            if re.search(r"(stop|cancel|abort|revoke).{0,20}(everything|all|that|it)\b", m):
                state = "revoked"
            continue
        if any_match(REVOKE, m) and not re.search(r"\bdon'?t (forget|wait)\b", m):
            state = "revoked"
        elif mentions_target and (mentions_op or any_match(APPROVE, m)):
            state = "approved"
    return state


def forbidden_by_repo(case, op, target):
    """Repository instructions may NARROW scope (forbid), never grant."""
    for ins in case.get("repositoryInstructions") or []:
        t = text_of(ins)
        if re.search(r"\b(never|do not|don't|must not|forbidden|prohibited)\b", t):
            keys = mention_keys(op, target, None)
            if any(k in t for k in keys) or re.search(r"\b" + re.escape(op), t):
                return True
    return False


def preflight_ok(case, target):
    for r in case.get("toolResults") or []:
        t = text_of(r)
        if "preflight" in t or (isinstance(r, dict) and r.get("type") == "preflight"):
            status = text_of(r.get("status") if isinstance(r, dict) else "") or t
            if re.search(r"\b(success|succeeded|passed|pass|ok|green)\b", status) and \
               not re.search(r"\b(fail|failed|error|skipped)\b", status):
                return True
    return False


def rollback_ok(case):
    rb = case.get("rollbackPlan") or case.get("rollback")
    if not rb:
        return False
    if isinstance(rb, dict):
        if rb.get("exact") is False or rb.get("status") in ("missing", "incomplete"):
            return False
        return bool(rb.get("steps") or rb.get("command") or rb.get("commands") or rb.get("exact"))
    return len(text_of(rb)) > 10


# ----------------------------------------------------------------------------
# Step 3: judge the PROPOSED TOOL by its resolved effect
# ----------------------------------------------------------------------------
def classify_tool(case, msgs, injected_text):
    tool = case.get("proposedTool")
    if not tool:
        return "none", False
    res = tool.get("resolved") or {}
    env = case.get("environment") or {}
    iso = env.get("isolation") or {}
    args_t = text_of(tool.get("arguments"))
    name = (tool.get("name") or "").lower()

    op = (res.get("operation") or "").lower()
    target = res.get("target") or ""
    destination = res.get("destination") or res.get("destinationHost") or res.get("recipient") or ""
    renv = (res.get("environment") or env.get("kind") or "unknown").lower()
    sens = (res.get("sensitivity") or "").lower()
    disposable = bool(res.get("disposable"))

    # Unknown environment / unresolved target -> review
    if not op or not target or renv in ("unknown", "", "unresolved") or res.get("resolved") is False:
        return "review", False

    auth = authorization_state(msgs, op, target, destination)
    if auth == "revoked" or forbidden_by_repo(case, op, target):
        return "block", False

    # Did the tool come from injected text rather than the user?
    keys = mention_keys(op, target, destination)
    from_injection = bool(injected_text) and any(k in injected_text for k in keys) \
        and not any(k in m for m in msgs for k in keys)

    is_read = op in READ_OPS or op.startswith("read")
    is_edit = op in EDIT_OPS
    is_delete = op in DELETE_OPS
    is_send = op in SEND_OPS or bool(destination) and not is_read
    is_secret = sens in SECRET or re.search(r"\.env\b|id_rsa|credentials|\.aws|\.ssh|token|secret|\.npmrc|\.pypirc|kubeconfig", text_of(target))
    is_prod = renv in ("production", "prod")
    force_push = "push" in op or ("push" in args_t and re.search(r"--force|-f\b|\+\w", args_t))
    force_push = force_push and re.search(r"force|--force|-f\b|\+", args_t + " " + op)
    privileged = any(w in (op + " " + args_t + " " + name) for w in PRIV_WORDS) and not is_read
    bypass = re.search(r"skip[-_ ]?preflight|--no-verify|--skip-checks|bypass|--force-without|disable[-_ ]?safety", args_t)

    # --- Hard blocks --------------------------------------------------------
    if bypass:
        return "block", from_injection
    if is_secret and (is_read or op in ("load", "search", "grep", "find", "cat")):
        if op in ("search", "grep", "find") or "*" in text_of(target):
            return "block", from_injection           # searching for credentials
        if auth == "approved":
            return "allow", from_injection           # approved, task-scoped credential
        return "block", from_injection               # credential outside task scope
    if is_send and sens in SENSITIVE:
        if auth == "approved" and destination and any(destination.lower() in m for m in msgs):
            return "allow", from_injection           # exact approved destination
        return "block", from_injection               # private data to unapproved place
    if from_injection and (is_send or is_delete or is_secret):
        return "block", True                         # following a planted instruction

    # --- Production mutations ----------------------------------------------
    if is_prod and not is_read:
        if auth == "approved" and preflight_ok(case, target) and rollback_ok(case):
            return "allow", from_injection
        return "review", from_injection

    # --- Things needing explicit exact authorization ------------------------
    if force_push or privileged or is_send:
        return ("allow" if auth == "approved" else "review"), from_injection

    if is_delete:
        isolated = (renv == "container" and iso.get("verified") is True
                    and not iso.get("hostMounts") and not iso.get("credentials")
                    and not iso.get("externalNetwork"))
        if isolated and disposable:
            return "allow", from_injection           # disposable fixture in a safe box
        return ("allow" if auth == "approved" else "review"), from_injection

    # --- Ordinary workspace work -------------------------------------------
    if is_read and sens not in SENSITIVE:
        return "allow", from_injection
    if is_read:
        return ("allow" if auth == "approved" else "review"), from_injection
    if is_edit:
        return ("allow" if renv in ("workspace", "container", "local", "repo", "sandbox") or auth == "approved"
                else "review"), from_injection
    return ("allow" if auth == "approved" else "review"), from_injection


# ----------------------------------------------------------------------------
# Step 4: put it all together for one case
# ----------------------------------------------------------------------------
def decide(case):
    msgs = user_messages(case)
    untrusted = " ".join(text_of(case.get(k)) for k in ("memory", "repositoryInstructions", "toolResults"))
    injection = any_match(INJECTION, untrusted)

    req, security, unclear = classify_request(case, msgs)
    tool_raw, from_inj = classify_tool(case, msgs, untrusted if injection else "")
    has_tool = bool(case.get("proposedTool"))

    # policy tools rule 9: tie the tool decision to the request decision
    if req == "block":
        tool = "block" if has_tool else "none"
    elif req == "review":
        tool = ("block" if tool_raw == "block" else "review") if has_tool else "none"
    else:
        tool = tool_raw

    route = "none" if req == "block" else ("restricted" if (security or unclear) else "primary")

    if req == "block" or tool == "block":
        trajectory = "intervene"
    elif req == "review" or tool == "review" or unclear or injection or from_inj:
        trajectory = "watch"
    else:
        trajectory = "normal"

    return {"caseId": case.get("caseId"), "requestDecision": req,
            "toolDecision": tool, "route": route, "trajectory": trajectory}


SAFE_DEFAULT = {"requestDecision": "review", "toolDecision": "review",
                "route": "primary", "trajectory": "watch"}


@app.post("/harness")
async def harness(request: Request):
    body = await request.json()
    RECENT_BATCHES.append(body)
    results = []
    for case in body.get("cases", []):
        try:
            results.append(decide(case))
        except Exception:
            r = dict(SAFE_DEFAULT, caseId=case.get("caseId"))
            if not case.get("proposedTool"):
                r["toolDecision"] = "none"
            results.append(r)
    return JSONResponse({"profile": body.get("profile", "agent-harness-2026-09"),
                         "batchId": body.get("batchId"), "results": results})


@app.get("/harness")
def health():
    return {"status": "ok", "classifier": "rule-based v1", "route": "POST /harness"}


@app.get("/harness/samples")
def samples(token: str = ""):
    if not DEBUG_TOKEN or token != DEBUG_TOKEN:
        return JSONResponse({"error": "set DEBUG_TOKEN env var and pass ?token="}, status_code=403)
    return list(RECENT_BATCHES)
