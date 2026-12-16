"""Conservative, local triage of observations; never verify or expose values.

Dispositions only downgrade an observation when the whole matched line is
recognizably an example, a placeholder, or a reference to a value stored
elsewhere (environment variable, secret manager, config object, function
call).  Anything ambiguous -- concatenations, mixed lines, bare literals --
stays in review.  Downgraded observations are still reported; they simply
do not count as likely exposures or gate the Action's ``review`` policy.
"""
from collections import Counter
import re

LABELS = {
    "likely-exposure": "Likely exposure (unverified)",
    "needs-review": "Needs review",
    "known-placeholder": "Recognized example or reference",
    "informational": "Informational identity",
}
PRIORITY = {name: rank for rank, name in enumerate(LABELS)}

# Credential-shaped assignment names shared by the scanner pattern and the
# triage parser so the two cannot drift apart.  The optional suffix covers
# names such as ``secret_key_base`` and ``token_value`` without matching
# ``password_hash`` (a hash is not the credential) or ``private_key_path``.
SECRET_KEYWORD = (
    r"(?:api[_-]?key|secret(?:[_-]?key)?|private[_-]?key|access[_-]?key"
    r"|encryption[_-]?key|signing[_-]?key|password|passwd|token)"
    r"(?:[_-](?:base|value))?"
)
# ``keyword = <rest of line>`` allowing quoted keys (JSON/YAML/Python dicts),
# Go ``:=`` and PHP ``=>`` separators.  Group 1 is the separator, group 2
# the right-hand side.
ASSIGNMENT = re.compile(
    SECRET_KEYWORD + r"""["']?\s*(:=|=>|[:=])\s*(.+?)\s*$""", re.I)

PLACEHOLDERS = frozenset({
    "test-key", "test-token", "test-password", "placeholder", "placeholder-value",
    "fixture-placeholder", "your-api-key", "your-api-key-here", "your_api_key_here",
    "your-token-here", "your_token_here", "example-key", "example-token", "changeme",
    "redacted", "masked", "none", "null", "undefined", "nil", "n/a", "tbd",
})
PLACEHOLDER_PATTERNS = tuple(re.compile(pattern) for pattern in (
    r"x{3,}|\*{3,}|•{3,}|\.{3,}|-{3,}|_{3,}",                    # xxxx, ****, ....
    r"<[^<>]*>",                                                  # <your-secret>
    r"\{\{.*\}\}",                                                # {{ template }}
    r"your[-_ ](?:api[-_ ]?key|password|secret|token|key|credential|auth)(?:[-_ ]here)?",
    r"your[-_ ].*[-_ ]here",                                      # your token here
    r"(?:replace|change)[-_ ]?me(?:[-_ ](?:with[-_ ])?(?:your[-_ ])?"
    r"(?:api[-_ ]?key|token|secret|password|key|credential))?(?:[-_ ]here)?",
    r"(?:insert|paste|put|enter|add)[-_ ].*[-_ ]here",            # insert-token-here
    r"(?:api[-_ ]?key|token|secret|password)[-_ ]here",           # api-key-here
    r"(?:example|sample|dummy|fake|placeholder|demo|mock)"
    r"(?:[-_ ](?:api|key|token|secret|password|value|credential))*"
    r"(?:[-_ ]\d+)?",                                             # example-api-key-123
    r"test[-_](?:key|token|password|secret)(?:[-_]\d+)?",         # test-key-1, not test-<random>
    r"not[-_ ]a[-_ ]real(?:[-_ ].*)?",                            # not-a-real-secret
    r"default[-_](?:password|secret|token|key)",
    r"todo(?:[-_ ].*)?",
    r"[a-z0-9/+]{8,}example(?:key)?",                                # published AWS example keys
))
# A reference to a value stored elsewhere, never a literal credential.
REFERENCE = re.compile(
    r"(?:google_secret_manager_secret(?:_version)?|var|local"
    r"|data\.google_secret_manager_secret(?:_version)?)"
    r"\.[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*")
ENV_REF = re.compile(
    r"(?:process\.env|import\.meta\.env)\.[A-Za-z_$][A-Za-z0-9_$]*"
    r"|\$\{[A-Za-z_][A-Za-z0-9_]*\}"
    r"|\$[A-Za-z_][A-Za-z0-9_]*"
    r"|%[A-Za-z_][A-Za-z0-9_]*%")
# Attribute chain such as settings.SECRET_KEY or req.body.password.  Segment
# length is capped so a dotted literal token (for example a JWT in an .env
# file) is not mistaken for a reference.
ATTRIBUTE_REF = re.compile(
    r"[A-Za-z_$][A-Za-z0-9_$]{0,23}(?:\.[A-Za-z_$][A-Za-z0-9_$]{0,23}){1,5}")
# Call or subscript expression: get_api_key(), os.environ["API_KEY"],
# vault.read("prod/api-key"), await fetch_token(), ++runToken.
CALL_REF = re.compile(
    r"(?:await\s+|new\s+|\+\+|--|!|~)?"
    r"[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)*"
    r"(?:\s*(?:\([^()]*\)|\[[^\[\]]*\]))+"
    r"(?:\.[A-Za-z_$][A-Za-z0-9_$]*(?:\s*(?:\([^()]*\)|\[[^\[\]]*\]))*)*")
# Quoted arguments inside a call must look like names or paths, not embedded
# literal material: os.getenv("API_KEY") is a reference, decrypt("aGVsbG8=")
# is not.
SAFE_CALL_ARG = re.compile(r"[\w./: -]{0,64}")
# Type annotations: token: Optional[str] = None, password: SecretStr.
TYPE_ANNOTATION = re.compile(
    r"(?:Optional|Union|Annotated|SecretStr|str|String|string|bytes|bytearray)"
    r"(?:\[.*\])?(?:\s*\|\s*None)?(?:\s*=\s*(?:None|null|undefined|\"\"|''))?")
# GitHub Actions / shell / template references, optionally quoted by caller.
TEMPLATE_REF = re.compile(
    r"\$\{\{\s*(?:secrets|vars|env)\.[A-Za-z_][A-Za-z0-9_]*\s*\}\}"
    r"|\{\{.*\}\}")
SHELL_DEFAULT = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _is_placeholder(value):
    folded = value.casefold()
    return folded in PLACEHOLDERS or any(
        pattern.fullmatch(folded) for pattern in PLACEHOLDER_PATTERNS)


def _looks_like_credential(value):
    if re.search(r"sk-|ghp_|github_pat_|AKIA|xox[baprs]-|AIza|glpat-", value):
        return True
    return (len(value) >= 20 and any(c.isdigit() for c in value)
            and any(c.isalpha() for c in value)
            and not any(c in value for c in "/. ")
            and value != value.upper())


def _is_reference(rhs, *, env_style_name, quoted=False):
    """True when the right-hand side references a value stored elsewhere."""
    if REFERENCE.fullmatch(rhs) or ENV_REF.fullmatch(rhs) or TEMPLATE_REF.fullmatch(rhs):
        return True
    if rhs.startswith(("!vault", "ENC[")):
        # Ansible Vault / SOPS ciphertext is designed to be committed.
        return True
    if quoted:
        # Inside quotes only explicit interpolation syntax is a reference;
        # a quoted attribute chain or identifier is a literal string.
        return False
    shell = SHELL_DEFAULT.fullmatch(rhs)
    if shell:
        # ${DB_PASSWORD} and ${DB_PASSWORD:-changeme} are references; a
        # non-placeholder fallback is a literal credential worth reviewing.
        return shell.group(2) is None or _is_placeholder(shell.group(2))
    if TYPE_ANNOTATION.fullmatch(rhs):
        return True
    if re.fullmatch(r"(?:\+\+|--)[A-Za-z_$][A-Za-z0-9_$]*"
                    r"|[A-Za-z_$][A-Za-z0-9_$]*(?:\+\+|--)", rhs):
        return True
    if CALL_REF.fullmatch(rhs):
        args = [a or b for a, b in
                re.findall(r'"([^"\r\n]*)"|\'([^\'\r\n]*)\'', rhs)]
        return all(SAFE_CALL_ARG.fullmatch(arg) and not _looks_like_credential(arg)
                   for arg in args)
    # Attribute references are code syntax; an uppercase NAME=value line is
    # an environment file, where a dotted value is a literal token.
    if not env_style_name and ATTRIBUTE_REF.fullmatch(rhs):
        return True
    # A bare camelCase identifier is a variable reference in code
    # (token: tokenValue); an all-lowercase or digit-bearing word could be
    # a literal password in YAML or an environment file, so it stays.
    if (not env_style_name
            and re.fullmatch(r"[A-Za-z_$][A-Za-z0-9_$]*", rhs)
            and any(c.isupper() for c in rhs[1:])
            and rhs != rhs.upper()):
        return True
    return False


def _secret_disposition(segment, prefix=""):
    assignment = ASSIGNMENT.fullmatch(segment)
    if not assignment:
        return "needs-review", "unverified-pattern"
    if assignment.group(1) == ":" and "?" in prefix:
        # Ternary branch (line ? line + " " + token : token), not assignment.
        return "known-placeholder", "ternary-expression"
    name = re.match(SECRET_KEYWORD, segment, re.I).group()
    env_style_name = name == name.upper() and any(c.isalpha() for c in name)
    rhs = assignment.group(2).strip()
    # Strip trailing punctuation/comments that cannot be part of the value:
    # token = "x",   token = "x")   token = "x"  # comment
    # Brackets are only stripped when unbalanced, so call expressions keep
    # their closing parenthesis.  Escaped quotes and a trailing literal \n
    # cover fixtures embedded in test source code.
    comment = re.match(r"^(.*?)\s+(?:#|//).*$", rhs)
    if comment and comment.group(1).count('"') % 2 == 0:
        rhs = comment.group(1).strip()
    while rhs:
        if rhs.endswith("\\n"):
            rhs = rhs[:-2].strip()
        elif rhs[-1] in ",;":
            rhs = rhs[:-1].strip()
        elif rhs[-1] == ")" and rhs.count(")") > rhs.count("("):
            rhs = rhs[:-1].strip()
        elif rhs[-1] == "]" and rhs.count("]") > rhs.count("["):
            rhs = rhs[:-1].strip()
        elif rhs[-1] == "}" and rhs.count("}") > rhs.count("{"):
            rhs = rhs[:-1].strip()
        elif rhs[-1] in "\"'" and rhs.count(rhs[-1]) % 2 == 1:
            # Unmatched trailing quote: a fixture's closing quote or the
            # opening quote of the next key in a single-line JSON object.
            rhs = rhs[:-1].strip()
        else:
            break
    # Documentation prose after a quoted example: token = "insert-token-here"
    # in your config.  Operators or further quoted values stay in review.
    prose = re.fullmatch(r"\\?([\"'`])([^\"']*)\\?\1\s+[A-Za-z][A-Za-z ]*\.?\s*", rhs)
    if prose and (_is_placeholder(prose.group(2))
                  or _is_reference(prose.group(2), env_style_name=env_style_name)):
        return "known-placeholder", "exact-placeholder-value"
    quoted = re.fullmatch(r"[A-Za-z]{0,2}\\?([\"'`])(.*)\\?\1", rhs)
    if quoted:
        value = quoted.group(2)
        if _is_placeholder(value):
            return "known-placeholder", "exact-placeholder-value"
        if _is_reference(value, env_style_name=env_style_name, quoted=True):
            return "known-placeholder", "static-reference-not-literal"
        # f"{settings.SECRET_KEY}" / "${process.env.TOKEN}" style templates
        # whose entire content is one reference.
        inner = re.fullmatch(r"\$\{(.+)\}|\{(.+)\}", value)
        if inner and _is_reference(inner.group(1) or inner.group(2),
                                   env_style_name=env_style_name):
            return "known-placeholder", "static-reference-not-literal"
        return "needs-review", "unverified-pattern"
    if _is_placeholder(rhs):
        return "known-placeholder", "exact-placeholder-value"
    if _is_reference(rhs, env_style_name=env_style_name):
        return "known-placeholder", "static-reference-not-literal"
    return "needs-review", "unverified-pattern"


ROLE_LOCALPARTS = frozenset({
    "support", "security", "contact", "hello", "info", "help", "sales",
    "press", "legal", "privacy", "abuse", "postmaster", "webmaster",
    "admin", "administrator", "team", "office", "enquiries", "inquiries",
    "feedback", "billing", "careers", "jobs", "marketing", "newsletter",
    "notifications", "alerts", "service", "services", "customer-service",
    "customerservice",
})
NO_REPLY_LOCALPARTS = frozenset({"noreply", "no-reply", "do-not-reply", "donotreply"})
VCS_HOSTS = frozenset({
    "github.com", "gitlab.com", "bitbucket.org", "codeberg.org",
    "ssh.dev.azure.com", "dev.azure.com", "git.sr.ht", "gitea.com",
})
PLACEHOLDER_LOCALPARTS = frozenset({
    "user", "username", "name", "your-name", "yourname", "your_name",
    "email", "your-email", "youremail", "your", "someone", "somebody", "anyone",
    "test", "example", "foo", "bar", "john.doe", "jane.doe", "johndoe",
    "janedoe", "firstname.lastname", "first.last", "your.username",
})
PLACEHOLDER_DOMAINS = frozenset({
    "domain.com", "company.com", "yourcompany.com", "your-company.com",
    "email.com", "somewhere.com", "website.com", "site.com", "host.com",
    "server.com",
})


def email_disposition(address, line=""):
    local, _, domain = address.rpartition("@")
    local, domain = local.casefold(), domain.casefold()
    if domain in {"example.com", "example.net", "example.org"} or domain.endswith(".invalid") or domain.endswith(".example") or domain.endswith(".test"):
        return "known-placeholder", "reserved-example-domain"
    if domain == "users.noreply.github.com" or domain.endswith(".iam.gserviceaccount.com") or domain == "developer.gserviceaccount.com":
        return "informational", "recognized-service-identity"
    if local == "git" and domain in VCS_HOSTS:
        return "informational", "vcs-ssh-remote"
    if local in NO_REPLY_LOCALPARTS:
        return "informational", "no-reply-address"
    if local in ROLE_LOCALPARTS:
        return "informational", "role-address"
    if domain.endswith((".internal", ".local", ".lan", ".home")):
        return "informational", "internal-hostname"
    if local.startswith(("your.", "your_", "your-")) or (
            local in PLACEHOLDER_LOCALPARTS and domain in PLACEHOLDER_DOMAINS):
        return "known-placeholder", "placeholder-address"
    if "copyright" in line.casefold() or "©" in line:
        return "informational", "copyright-attribution"
    return "needs-review", "email-shaped-value"


GENERIC_HOME_USERS = frozenset({
    "runner", "user", "username", "your-username", "your_username", "ubuntu",
    "ec2-user", "node", "vscode", "codespace", "gitpod", "shared", "public",
    "default", "admin", "administrator", "root", "home", "me", "you",
    "someone", "johndoe", "janedoe", "john.doe", "jane.doe", "test",
    "example", "demo", "guest", "www-data", "deploy", "app", "ci", "build",
    "jenkins", "circleci", "travis", "azureuser", "opc", "centos", "debian",
    "fedora", "arch", "pi", "vagrant", "docker", "container", "service",
    "system", "user.name", "your.name",
})


def home_path_disposition(match_text):
    user = re.split(r"[/\\]", match_text.rstrip("/\\"))[-1]
    if user.casefold() in GENERIC_HOME_USERS or re.fullmatch(
            r"<[^<>]*>|\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*"
            r"|\$\{[A-Za-z_][A-Za-z0-9_]*\}|%[A-Za-z_][A-Za-z0-9_]*%"
            r"|USER(?:NAME)?", user):
        return "known-placeholder", "generic-home-path"
    return "needs-review", "machine-specific-path"


def text_disposition(category, line, matches):
    if category == "possible-email":
        dispositions = [email_disposition(m.group(), line) for m in matches]
        return min(dispositions, key=lambda pair: PRIORITY[pair[0]])
    if category == "local-home-path":
        dispositions = [home_path_disposition(m.group()) for m in matches]
        return min(dispositions, key=lambda pair: PRIORITY[pair[0]])
    if category == "private-key-marker":
        return "likely-exposure", "private-key-marker"
    if category == "possible-secret":
        # Evaluate each assignment on the line separately (single-line JSON
        # objects are common); the worst disposition wins, so a real value
        # beside a placeholder still gates review.
        starts = [match.start() for match in matches] + [len(line)]
        dispositions = [_secret_disposition(line[starts[i]:starts[i + 1]],
                                            line[:starts[i]])
                        for i in range(len(matches))]
        return min(dispositions, key=lambda pair: PRIORITY[pair[0]])
    return "needs-review", "unverified-pattern"


def disposition(item):
    value = item.get("disposition")
    if value in LABELS:
        return value
    if item.get("category") in {"gitleaks-secret", "historical-gitleaks-secret", "private-key-marker"}:
        return "likely-exposure"
    return "needs-review"


def disposition_counts(findings):
    totals = Counter(disposition(item) for item in findings)
    return {name: totals[name] for name in LABELS}


def annotate_report(report):
    findings = report["findings"]
    # Gitleaks' generic rule is heuristic and its values stay redacted, so it
    # cannot triage placeholders itself.  When the built-in rules already
    # recognized the exact same path and line as an example or reference,
    # carry that disposition over instead of double-counting a false alarm.
    # Specific detector rules are never downgraded this way.
    recognized = {(item.get("path"), item.get("line"))
                  for item in findings
                  if item.get("category") == "possible-secret"
                  and disposition(item) == "known-placeholder"}
    for item in findings:
        if (item.get("category") in {"gitleaks-secret", "historical-gitleaks-secret"}
                and item.get("rule_id") == "generic-api-key"
                and (item.get("path"), item.get("line")) in recognized):
            item["disposition"] = "known-placeholder"
            item["disposition_reason"] = "corroborated-placeholder"
    for item in findings:
        item.setdefault("disposition", disposition(item))
    report["dispositions"] = disposition_counts(findings)
