"""Comprehensive, low-false-positive security rules for Node/Next.js, PHP, Docker & Config."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

from .detector import (
    is_compose_file,
    is_dockerfile,
    is_env_example,
    is_env_file,
    is_test_file,
)
from .models import Finding, LocalizedText, RuleMeta, Severity
from .redaction import safe_snippet

JS_EXTS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
PHP_EXTS = {".php", ".phtml"}
CONFIG_EXTS = {".env", ".ini", ".yml", ".yaml", ".json", ".toml", ".conf", ".cfg"}


@dataclass(frozen=True)
class LineRule:
    meta: RuleMeta
    pattern: re.Pattern[str]
    file_matcher: Callable[[Path], bool]
    exclude_pattern: Optional[re.Pattern[str]] = None
    skip_comments: bool = True
    file_content_required: Optional[re.Pattern[str]] = None


def _is_js(p: Path) -> bool:
    return p.suffix.lower() in JS_EXTS


def _is_php(p: Path) -> bool:
    return p.suffix.lower() in PHP_EXTS or p.name.lower().endswith(".blade.php")


def _is_blade(p: Path) -> bool:
    return p.name.lower().endswith(".blade.php")


def _is_code_or_env(p: Path) -> bool:
    if is_env_example(p):
        return False
    return (
        _is_js(p)
        or _is_php(p)
        or is_env_file(p)
        or p.suffix.lower() in CONFIG_EXTS
        or is_dockerfile(p)
        or is_compose_file(p)
    )


def _is_source_code(p: Path) -> bool:
    return _is_js(p) or _is_php(p)


def _is_config_or_env(p: Path) -> bool:
    if is_env_example(p):
        return False
    return is_env_file(p) or p.suffix.lower() in {".ini", ".yml", ".yaml", ".json", ".php", ".js", ".ts"}


def _is_comment_line(line: str) -> bool:
    s = line.strip()
    return (
        s.startswith("//")
        or s.startswith("#")
        or s.startswith("/*")
        or s.startswith("*")
        or s.startswith("<!--")
    )


# ---------------------------------------------------------------------------
# Line-based rules
# ---------------------------------------------------------------------------

LINE_RULES: list[LineRule] = [
    # === 1. SECRETS & API KEYS ===
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-001",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("Clé d'accès AWS exposée dans le code", "Exposed AWS Access Key ID"),
            description=LocalizedText(
                "Une clé AWS écrite en dur dans le code peut être récupérée par n'importe qui ayant accès au dépôt et utilisée pour compromettre votre infrastructure cloud ou générer des factures massives.",
                "A hardcoded AWS Access Key ID can be stolen by anyone with repository access to compromise cloud resources or rack up massive bills.",
            ),
            remediation=LocalizedText(
                "Révoquez immédiatement cette clé dans AWS IAM, générez-en une nouvelle et chargez-la via une variable d'environnement (ex: process.env.AWS_ACCESS_KEY_ID ou getenv('AWS_ACCESS_KEY_ID')).",
                "Revoke this key immediately in AWS IAM, rotate it, and load it from an environment variable (e.g., process.env.AWS_ACCESS_KEY_ID or getenv('AWS_ACCESS_KEY_ID')).",
            ),
            is_secret=True,
        ),
        pattern=re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-002",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("Clé secrète Stripe exposée", "Exposed Stripe Secret Key"),
            description=LocalizedText(
                "Une clé secrète Stripe dans le code donne un accès direct aux paiements, remboursements et données clients de votre compte Stripe.",
                "A hardcoded Stripe secret key grants direct access to payments, refunds, and customer records on your Stripe account.",
            ),
            remediation=LocalizedText(
                "Révoquez la clé dans le tableau de bord Stripe et utilisez process.env.STRIPE_SECRET_KEY / $_ENV['STRIPE_SECRET_KEY'] côté serveur uniquement.",
                "Rotate the key in the Stripe dashboard and load it strictly server-side from process.env.STRIPE_SECRET_KEY / $_ENV['STRIPE_SECRET_KEY'].",
            ),
            is_secret=True,
        ),
        pattern=re.compile(r"\b[sr]k_(?:live|test)_[0-9a-zA-Z]{16,}\b"),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-003",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("Clé API d'IA (OpenAI / Anthropic / xAI) exposée", "Exposed AI Provider API Key (OpenAI / Anthropic / xAI)"),
            description=LocalizedText(
                "Une clé API d'IA en dur est très vite repérée par des bots automatisés qui vident votre crédit en quelques minutes.",
                "Hardcoded AI API keys are rapidly harvested by automated bots that drain your billing credits within minutes.",
            ),
            remediation=LocalizedText(
                "Révoquez la clé chez le fournisseur (OpenAI, Anthropic, xAI) et injectez-la uniquement via les variables d'environnement du serveur.",
                "Revoke the key with your AI provider (OpenAI, Anthropic, xAI) and inject it strictly via server-side environment variables.",
            ),
            is_secret=True,
        ),
        pattern=re.compile(r"\b(?:sk-(?:proj-|ant-api\d\d-|ant-)?[A-Za-z0-9_-]{20,}|xai-[A-Za-z0-9_-]{20,})\b"),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-004",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("Jeton GitHub (PAT) exposé", "Exposed GitHub Personal Access Token"),
            description=LocalizedText(
                "Un jeton GitHub en dur permet à un attaquant de lire vos dépôts privés, pousser du code malveillant ou voler vos secrets CI/CD.",
                "A hardcoded GitHub token lets an attacker read private repos, push malicious code, or steal CI/CD secrets.",
            ),
            remediation=LocalizedText(
                "Révoquez le jeton dans GitHub Settings > Developer settings et utilisez un secret d'environnement ou un GitHub App token éphémère.",
                "Revoke the token in GitHub Settings > Developer settings and use an environment secret or short-lived GitHub App token.",
            ),
            is_secret=True,
        ),
        pattern=re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-005",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("Clé privée cryptographique dans le dépôt", "Private Cryptographic Key Committed"),
            description=LocalizedText(
                "Une clé privée (SSH, TLS, JWT RS256) stockée dans le code compromet immédiatement l'authentification ou le chiffrement de votre serveur.",
                "A private key (SSH, TLS, JWT RS256) stored in source code immediately compromises server authentication or encryption.",
            ),
            remediation=LocalizedText(
                "Supprimez le fichier/bloc de clé privée, générez une nouvelle paire de clés et montez la clé en lecture seule hors du code (secrets Docker ou gestionnaire de secrets).",
                "Remove the private key material, generate a new key pair, and mount the key read-only outside the repo (Docker secrets or a secret manager).",
            ),
            is_secret=True,
        ),
        pattern=re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-006",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText("URL de base de données avec mot de passe en dur", "Hardcoded Database URL with Password"),
            description=LocalizedText(
                "Les identifiants de base de données ou Redis écrits directement dans le code exposent toutes vos données en cas de fuite du dépôt.",
                "Database or Redis credentials embedded directly in code expose all stored data if the repository leaks.",
            ),
            remediation=LocalizedText(
                "Déplacez l'URL complète dans une variable d'environnement DATABASE_URL hors du dépôt (et changez le mot de passe).",
                "Move the connection string to a DATABASE_URL environment variable outside the repository and rotate the password.",
            ),
            is_secret=True,
        ),
        pattern=re.compile(
            r"(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?)://[^/\s:@]+:[^/\s@\$\{\}]{3,}@",
            re.IGNORECASE,
        ),
        file_matcher=lambda p: _is_source_code(p) or is_compose_file(p),
        skip_comments=False,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-007",
            category="secrets",
            severity=Severity.HIGH,
            title=LocalizedText("Secret JWT / session / API codé en dur", "Hardcoded JWT / Session / API Secret"),
            description=LocalizedText(
                "Un secret de signature JWT ou de session écrit en dur permet à un attaquant de forger des cookies ou jetons administrateur valides.",
                "A hardcoded JWT or session signing secret allows an attacker to forge valid admin tokens or session cookies.",
            ),
            remediation=LocalizedText(
                "Remplacez la valeur littérale par process.env.JWT_SECRET (ou getenv('JWT_SECRET')) et faites échouer le démarrage si la variable est absente.",
                "Replace the literal string with process.env.JWT_SECRET (or getenv('JWT_SECRET')) and fail fast at startup if unset.",
            ),
            is_secret=True,
        ),
        pattern=re.compile(
            r"\b(?:JWT_SECRET|SESSION_SECRET|APP_SECRET|API_SECRET|SECRET_KEY|WEBHOOK_SECRET|AUTH_SECRET)\s*[:=]\s*['\"][^'\"]{8,}['\"]",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
        exclude_pattern=re.compile(r"process\.env|getenv\(|\$_ENV|\$_SERVER"),
        skip_comments=True,
    ),

    # === 2. SQL INJECTION ===
    LineRule(
        meta=RuleMeta(
            rule_id="SQLI-001",
            category="sqli",
            severity=Severity.CRITICAL,
            title=LocalizedText("Injection SQL potentielle (Node.js / JS)", "Potential SQL Injection (Node.js / JS)"),
            description=LocalizedText(
                "Concaténer ou interpoler directement des variables dans une requête SQL permet à un attaquant de lire, modifier ou supprimer toute la base de données.",
                "Concatenating or interpolating variables directly into SQL lets an attacker read, alter, or wipe your entire database.",
            ),
            remediation=LocalizedText(
                "Utilisez des requêtes paramétrées (ex: db.query('SELECT * FROM users WHERE id = $1', [id])) ou les méthodes typées de votre ORM (Prisma findUnique, Drizzle eq).",
                "Use parameterized queries (e.g., db.query('SELECT * FROM users WHERE id = $1', [id])) or typed ORM methods (Prisma findUnique, Drizzle eq).",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(
            r"(?:\.(?:query|execute|\$queryRawUnsafe|\$executeRawUnsafe)|\braw\s*)\s*\(\s*(?:\x60[^\x60]*\$\{|['\"][^'\"]*(?:SELECT|INSERT|UPDATE|DELETE|WHERE)[^'\"]*['\"]\s*\+)",
            re.IGNORECASE,
        ),
        file_matcher=_is_js,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SQLI-002",
            category="sqli",
            severity=Severity.CRITICAL,
            title=LocalizedText("Injection SQL potentielle (PHP)", "Potential SQL Injection (PHP)"),
            description=LocalizedText(
                "Insérer une variable PHP directement dans une requête SQL (mysqli_query, PDO::query, DB::raw, whereRaw) expose la base à une compromission complète.",
                "Interpolating or concatenating a PHP variable into SQL (mysqli_query, PDO::query, DB::raw, whereRaw) exposes the database to full compromise.",
            ),
            remediation=LocalizedText(
                "Utilisez des requêtes préparées avec liaisons de paramètres : $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]); (ou Eloquent avec bindings).",
                "Use prepared statements with parameter bindings: $stmt = $pdo->prepare('SELECT * FROM users WHERE id = ?'); $stmt->execute([$id]); (or Eloquent bindings).",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(
            r"(?:mysqli_query|mysql_query|->query|DB::raw|DB::select|->whereRaw)\s*\([^;\)]*(?:\"(?:[^\"]*\$[a-zA-Z_])|['\"][^'\"]*['\"]\s*\.\s*\$)",
            re.IGNORECASE,
        ),
        file_matcher=_is_php,
    ),

    # === 3. XSS ===
    LineRule(
        meta=RuleMeta(
            rule_id="XSS-001",
            category="xss",
            severity=Severity.HIGH,
            title=LocalizedText("XSS potentiel via dangerouslySetInnerHTML", "Potential XSS via dangerouslySetInnerHTML"),
            description=LocalizedText(
                "Injecter du HTML dynamique dans React contourne l'échappement automatique et permet d'exécuter du JavaScript malveillant dans le navigateur des victimes (vol de session).",
                "Injecting dynamic HTML in React bypasses automatic escaping and enables arbitrary JavaScript execution in users' browsers (session hijacking).",
            ),
            remediation=LocalizedText(
                "Rendez le texte directement en JSX ({texte}) ; si du HTML riche est indispensable, nettoyez-le strictement avec DOMPurify.sanitize(html) avant affichage.",
                "Render plain text via JSX ({text}); if rich HTML is required, sanitize it strictly with DOMPurify.sanitize(html) first.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?!['\"][^'\"]*['\"]\s*\}\})"),
        file_matcher=_is_js,
        exclude_pattern=re.compile(r"DOMPurify\.sanitize|sanitizeHtml"),
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="XSS-002",
            category="xss",
            severity=Severity.HIGH,
            title=LocalizedText("XSS DOM potentiel (innerHTML / document.write)", "Potential DOM XSS (innerHTML / document.write)"),
            description=LocalizedText(
                "Assigner une chaîne dynamique à innerHTML, outerHTML ou document.write exécute les balises <script> ou gestionnaires d'événements injectés par un attaquant.",
                "Assigning dynamic strings to innerHTML, outerHTML, or document.write executes attacker-injected scripts or event handlers.",
            ),
            remediation=LocalizedText(
                "Utilisez element.textContent = valeur pour du texte simple, ou nettoyez avec DOMPurify avant toute insertion HTML.",
                "Use element.textContent = value for plain text, or sanitize with DOMPurify before inserting HTML.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(r"(?:\.(?:innerHTML|outerHTML)\s*=(?!\s*(?:\"\"|''|\x60\x60))|document\.write\s*\()"),
        file_matcher=_is_js,
        exclude_pattern=re.compile(r"DOMPurify\.sanitize|sanitizeHtml"),
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="XSS-003",
            category="xss",
            severity=Severity.CRITICAL,
            title=LocalizedText("XSS réfléchi : affichage PHP non échappé d'une entrée utilisateur", "Reflected XSS: Unescaped PHP Output of User Input"),
            description=LocalizedText(
                "Afficher directement $_GET, $_POST, $_REQUEST ou $_COOKIE avec echo/print permet d'injecter du code HTML/JS arbitraire dans la page.",
                "Directly echoing $_GET, $_POST, $_REQUEST, or $_COOKIE allows injecting arbitrary HTML/JS into the rendered page.",
            ),
            remediation=LocalizedText(
                "Échappez systématiquement toute sortie HTML : echo htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');.",
                "Always escape HTML output: echo htmlspecialchars($val, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');.",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"(?:\becho\b|\bprint\b|<\?=)[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b"),
        file_matcher=_is_php,
        exclude_pattern=re.compile(r"htmlspecialchars|htmlentities|esc_html|esc_attr|\be\s*\("),
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="XSS-004",
            category="xss",
            severity=Severity.HIGH,
            title=LocalizedText("Affichage Blade non échappé ({!! !!})", "Unescaped Laravel Blade Output ({!! !!})"),
            description=LocalizedText(
                "La syntaxe Blade {!! ... !!} désactive l'échappement HTML et ouvre une faille XSS si la variable provient d'un utilisateur ou de la base sans assainissement.",
                "Blade {!! ... !!} disables HTML escaping and introduces XSS if the variable contains untrusted user or database content.",
            ),
            remediation=LocalizedText(
                "Remplacez {!! $var !!} par {{ $var }} pour activer l'échappement automatique, ou passez la valeur dans HTMLPurifier côté serveur.",
                "Replace {!! $var !!} with {{ $var }} for automatic escaping, or sanitize server-side with HTMLPurifier.",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"\{!!\s*[^!]+!!\}"),
        file_matcher=_is_blade,
    ),

    # === 4. RCE / COMMAND INJECTION / DESERIALIZATION ===
    LineRule(
        meta=RuleMeta(
            rule_id="RCE-001",
            category="rce",
            severity=Severity.CRITICAL,
            title=LocalizedText("Exécution de code dynamique (eval / new Function)", "Dynamic Code Execution (eval / new Function)"),
            description=LocalizedText(
                "eval() et new Function() exécutent du code JavaScript arbitraire ; si une donnée utilisateur y atteint, le serveur ou le navigateur est entièrement compromis.",
                "eval() and new Function() execute arbitrary JavaScript; if user input reaches them, the server or client is fully compromised.",
            ),
            remediation=LocalizedText(
                "Supprimez eval() / new Function(). Utilisez JSON.parse() pour des données structurées ou une table de correspondance (map) de fonctions autorisées.",
                "Remove eval() / new Function(). Use JSON.parse() for data or an explicit allowlist map of permitted functions.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(r"(?:(?<!\.)\beval\s*\(|\bnew\s+Function\s*\()"),
        file_matcher=_is_js,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="RCE-002",
            category="rce",
            severity=Severity.CRITICAL,
            title=LocalizedText("Injection de commande système (child_process)", "OS Command Injection (child_process)"),
            description=LocalizedText(
                "Passer une commande construite par interpolation ou avec shell: true à child_process permet à un attaquant d'enchaîner des commandes système (; rm -rf, | curl...).",
                "Passing interpolated strings or shell: true to child_process lets an attacker chain arbitrary OS commands.",
            ),
            remediation=LocalizedText(
                "Utilisez execFile() ou spawn() avec un tableau d'arguments fixe et shell: false, en validant strictement chaque argument par liste blanche.",
                "Use execFile() or spawn() with an explicit argument array and shell: false, validating every argument against a strict allowlist.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(
            r"(?:\b(?:exec|execSync)\s*\(\s*(?:\x60[^\x60]*\$\{|[^,\)]*\+)|\bshell\s*:\s*true\b)"
        ),
        file_matcher=_is_js,
        exclude_pattern=re.compile(r"(?:RegExp\s*\([^)]*\)|/[^/\n]+/[gimsuvy]*)\.exec\s*\("),
        file_content_required=re.compile(r"\bchild_process\b"),
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="RCE-003",
            category="rce",
            severity=Severity.CRITICAL,
            title=LocalizedText("Exécution de commande / code PHP avec variable", "PHP Command / Code Execution with Variable"),
            description=LocalizedText(
                "Appeler eval, exec, shell_exec, system, passthru, popen ou proc_open avec une variable expose le serveur à une prise de contrôle totale (RCE).",
                "Calling eval, exec, shell_exec, system, passthru, popen, or proc_open with a variable exposes the server to Remote Code Execution (RCE).",
            ),
            remediation=LocalizedText(
                "Évitez les appels shell en PHP ; si indispensable, n'acceptez que des commandes fixes et échappez tout argument avec escapeshellarg() après validation stricte.",
                "Avoid shell calls in PHP; if unavoidable, hardcode the binary and escape every validated argument with escapeshellarg().",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"\b(?:eval|exec|shell_exec|system|passthru|popen|proc_open)\s*\([^;]*\$"),
        file_matcher=_is_php,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="RCE-004",
            category="rce",
            severity=Severity.CRITICAL,
            title=LocalizedText("Désérialisation PHP non sécurisée (unserialize)", "Insecure PHP Deserialization (unserialize)"),
            description=LocalizedText(
                "unserialize() sur des données non fiables peut instancier des objets arbitraires (PHP Object Injection) et mener directement à une exécution de code (RCE).",
                "unserialize() on untrusted data can instantiate arbitrary classes (PHP Object Injection) and lead directly to Remote Code Execution.",
            ),
            remediation=LocalizedText(
                "Remplacez unserialize() par json_decode(). Si unserialize() est imposé, passez impérativement ['allowed_classes' => false].",
                "Replace unserialize() with json_decode(). If unserialize() is unavoidable, always pass ['allowed_classes' => false].",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"\bunserialize\s*\("),
        file_matcher=_is_php,
        exclude_pattern=re.compile(r"allowed_classes['\"]\s*=>\s*false"),
    ),

    # === 5. PATH TRAVERSAL / LFI ===
    LineRule(
        meta=RuleMeta(
            rule_id="PATH-001",
            category="path_traversal",
            severity=Severity.CRITICAL,
            title=LocalizedText("Traversée de répertoire potentielle (Node.js)", "Potential Path Traversal (Node.js)"),
            description=LocalizedText(
                "Construire un chemin de fichier directement avec req.params, req.query ou req.body permet à un attaquant de lire /etc/passwd ou votre .env via ../../.",
                "Building file paths directly from req.params, req.query, or req.body lets attackers read /etc/passwd or .env via ../../ traversal.",
            ),
            remediation=LocalizedText(
                "Extrayez uniquement path.basename(input), résolvez le chemin complet avec path.resolve(BASE_DIR, safeName) et vérifiez qu'il commence bien par BASE_DIR + path.sep.",
                "Use path.basename(input), resolve with path.resolve(BASE_DIR, safeName), and assert the resolved path starts with BASE_DIR + path.sep.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(
            r"(?:fs\.(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync)|path\.(?:join|resolve))\s*\([^;\)]*req\.(?:params|query|body)\b"
        ),
        file_matcher=_is_js,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="PATH-002",
            category="path_traversal",
            severity=Severity.CRITICAL,
            title=LocalizedText("Inclusion de fichier locale (LFI) / Path Traversal PHP", "PHP Local File Inclusion (LFI) / Path Traversal"),
            description=LocalizedText(
                "Passer $_GET, $_POST ou $_REQUEST dans include, require, file_get_contents ou readfile permet de lire des fichiers sensibles ou d'exécuter du code arbitraire.",
                "Passing $_GET, $_POST, or $_REQUEST into include, require, file_get_contents, or readfile allows reading sensitive files or executing arbitrary PHP.",
            ),
            remediation=LocalizedText(
                "N'incluez jamais un chemin venu de l'utilisateur : utilisez une table de correspondance fixe (liste blanche) ou vérifiez basename() + realpath() dans un répertoire autorisé.",
                "Never pass user input to include/require: map keys via an explicit allowlist, or enforce basename() + realpath() within a fixed base directory.",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(
            r"\b(?:include|include_once|require|require_once|file_get_contents|readfile|fopen)\s*\(?[^;]*\$_(?:GET|POST|REQUEST|COOKIE)\b"
        ),
        file_matcher=_is_php,
    ),

    # === 6. SSRF ===
    LineRule(
        meta=RuleMeta(
            rule_id="SSRF-001",
            category="ssrf",
            severity=Severity.HIGH,
            title=LocalizedText("SSRF potentiel : requête serveur vers une URL utilisateur (Node.js)", "Potential SSRF: Server-Side Request to User URL (Node.js)"),
            description=LocalizedText(
                "Laisser le serveur contacter une URL fournie par le visiteur permet d'accéder aux services internes (127.0.0.1, Redis, métadonnées cloud 169.254.169.254).",
                "Fetching a user-supplied URL from the server lets attackers reach internal services (127.0.0.1, Redis, cloud metadata 169.254.169.254).",
            ),
            remediation=LocalizedText(
                "Validez le schéma (https uniquement), restreignez les domaines à une liste blanche, résolvez le DNS et bloquez toute IP privée/loopback/link-local avant la requête.",
                "Enforce https-only, restrict hostnames to an allowlist, resolve DNS, and block private/loopback/link-local IP ranges before fetching.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(
            r"\b(?:fetch|axios(?:\.(?:get|post|put|delete|request))?|got|http\.get|https\.get)\s*\([^;\)]*req\.(?:query|body|params)\b"
        ),
        file_matcher=_is_js,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="SSRF-002",
            category="ssrf",
            severity=Severity.HIGH,
            title=LocalizedText("SSRF potentiel : cURL PHP vers une URL utilisateur", "Potential SSRF: PHP cURL Request to User URL"),
            description=LocalizedText(
                "Passer directement $_GET/$_POST dans curl_init ou CURLOPT_URL permet à un attaquant de scanner votre réseau interne ou lire les métadonnées cloud.",
                "Passing $_GET/$_POST directly into curl_init or CURLOPT_URL lets attackers probe your internal network or cloud metadata endpoints.",
            ),
            remediation=LocalizedText(
                "Validez l'URL via parse_url(), imposez https et une liste blanche de domaines, vérifiez que l'IP résolue est publique (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) et désactivez les redirections libres.",
                "Validate via parse_url(), enforce https and a domain allowlist, verify resolved IPs are public (FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE), and restrict redirects.",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(
            r"(?:curl_init\s*\([^;]*\$_(?:GET|POST|REQUEST)|CURLOPT_URL[^;]*\$_(?:GET|POST|REQUEST))"
        ),
        file_matcher=_is_php,
    ),

    # === 7. CSRF & INSECURE COOKIES ===
    LineRule(
        meta=RuleMeta(
            rule_id="COOKIE-001",
            category="csrf_cookies",
            severity=Severity.HIGH,
            title=LocalizedText("Cookie configuré sans protection (httpOnly/secure/SameSite)", "Insecure Cookie Configuration (httpOnly/secure/SameSite)"),
            description=LocalizedText(
                "Un cookie sans httpOnly peut être volé par un script XSS, et un cookie sans secure peut être intercepté en clair sur le réseau.",
                "Cookies without httpOnly can be stolen via XSS, and cookies without secure can be intercepted over unencrypted connections.",
            ),
            remediation=LocalizedText(
                "Définissez httpOnly: true, secure: true (en production) et sameSite: 'lax' (ou 'strict') sur tous les cookies de session et d'authentification.",
                "Set httpOnly: true, secure: true (in production), and sameSite: 'lax' (or 'strict') on all session and auth cookies.",
            ),
        ),
        pattern=re.compile(
            r"(?:\bhttpOnly\s*:\s*false\b|\bsecure\s*:\s*false\b|SameSite\s*=\s*None(?![^;\n]*Secure)|setcookie\s*\([^;]*,\s*false\s*,\s*false\s*\))",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="CSRF-001",
            category="csrf_cookies",
            severity=Severity.HIGH,
            title=LocalizedText("Protection CSRF désactivée", "CSRF Protection Disabled"),
            description=LocalizedText(
                "Désactiver la protection CSRF permet à un site tiers malveillant de déclencher des actions sensibles (virement, changement d'email) à l'insu d'un utilisateur connecté.",
                "Disabling CSRF protection allows malicious third-party sites to trigger state-changing requests on behalf of logged-in users.",
            ),
            remediation=LocalizedText(
                "Réactivez la vérification CSRF sur toutes les routes d'écriture (POST/PUT/PATCH/DELETE) et n'exemptez que les webhooks vérifiés par signature cryptographique.",
                "Re-enable CSRF verification on all state-changing routes and only exempt webhooks verified by cryptographic signatures.",
            ),
        ),
        pattern=re.compile(
            r"(?:\bcsrf\s*:\s*false\b|@csrf_exempt|\$except\s*=\s*\[\s*['\"]\*['\"]\s*\])",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),

    # === 8. CORS ===
    LineRule(
        meta=RuleMeta(
            rule_id="CORS-002",
            category="cors",
            severity=Severity.MEDIUM,
            title=LocalizedText("En-tête CORS ouvert à tous les domaines (*)", "Wildcard CORS Header (Access-Control-Allow-Origin: *)"),
            description=LocalizedText(
                "Un en-tête Access-Control-Allow-Origin: * autorise n'importe quel site externe à interroger votre API depuis le navigateur de vos utilisateurs.",
                "Access-Control-Allow-Origin: * allows any external website to call your API from your users' browsers.",
            ),
            remediation=LocalizedText(
                "Restreignez Access-Control-Allow-Origin à la liste exacte de vos domaines frontend autorisés (ex: https://votre-domaine.fr).",
                "Restrict Access-Control-Allow-Origin to an explicit allowlist of your trusted frontend origins.",
            ),
        ),
        pattern=re.compile(
            r"(?:Access-Control-Allow-Origin['\"\s:,]+\*|cors\s*\(\s*\{\s*origin\s*:\s*['\"]\*['\"])",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),

    # === 9. AUTH BYPASS, WEAK JWT & CRYPTO ===
    LineRule(
        meta=RuleMeta(
            rule_id="AUTH-001",
            category="auth_crypto",
            severity=Severity.CRITICAL,
            title=LocalizedText("JWT décodé sans vérification de signature ou algorithme 'none'", "JWT Decoded Without Verification or 'none' Algorithm"),
            description=LocalizedText(
                "jwt.decode() lit le contenu d'un jeton sans vérifier sa signature : un attaquant peut modifier son rôle en 'admin' et contourner complètement l'authentification.",
                "jwt.decode() reads claims without verifying the signature, allowing attackers to forge admin claims and bypass authentication.",
            ),
            remediation=LocalizedText(
                "Utilisez toujours jwt.verify(token, secret, { algorithms: ['HS256'] }) (ou RS256) côté serveur et n'autorisez jamais l'algorithme 'none'.",
                "Always use jwt.verify(token, secret, { algorithms: ['HS256'] }) (or RS256) server-side and never allow the 'none' algorithm.",
            ),
        ),
        pattern=re.compile(
            r"(?:\bjwt\.decode\s*\(|algorithms\s*:\s*\[[^\]]*['\"]none['\"])",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="AUTH-002",
            category="auth_crypto",
            severity=Severity.CRITICAL,
            title=LocalizedText("Vérification des certificats TLS/SSL désactivée", "TLS/SSL Certificate Verification Disabled"),
            description=LocalizedText(
                "Désactiver la vérification TLS expose toutes vos connexions sortantes (API, base, webhooks) aux attaques de l'homme du milieu (MITM).",
                "Disabling TLS verification exposes all outbound connections (APIs, DBs, webhooks) to Man-in-the-Middle (MITM) interception.",
            ),
            remediation=LocalizedText(
                "Supprimez rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0 et CURLOPT_SSL_VERIFYPEER => false ; installez le certificat CA approprié si nécessaire.",
                "Remove rejectUnauthorized: false, NODE_TLS_REJECT_UNAUTHORIZED=0, and CURLOPT_SSL_VERIFYPEER => false; configure proper CA certificates instead.",
            ),
        ),
        pattern=re.compile(
            r"(?:rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|CURLOPT_SSL_VERIFYPEER\s*(?:,|=>)\s*(?:false|0))",
            re.IGNORECASE,
        ),
        file_matcher=_is_code_or_env,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="CRYPTO-001",
            category="auth_crypto",
            severity=Severity.HIGH,
            title=LocalizedText("Hachage de mot de passe obsolète (MD5 / SHA-1)", "Weak Password Hashing (MD5 / SHA-1)"),
            description=LocalizedText(
                "MD5 et SHA-1 sont bien trop rapides et cassables en quelques secondes sur GPU en cas de fuite de base de données.",
                "MD5 and SHA-1 are fast, broken hashes that can be cracked in seconds on GPUs if your database leaks.",
            ),
            remediation=LocalizedText(
                "Utilisez Argon2id ou bcrypt (en Node: argon2 / bcryptjs ; en PHP: password_hash($pwd, PASSWORD_ARGON2ID) et password_verify()).",
                "Use Argon2id or bcrypt (Node: argon2 / bcryptjs; PHP: password_hash($pwd, PASSWORD_ARGON2ID) and password_verify()).",
            ),
        ),
        pattern=re.compile(
            r"(?:\b(?:md5|sha1)\s*\([^\)]*(?:pass|pwd|password|mdp)|createHash\s*\(\s*['\"](?:md5|sha1)['\"]\s*\)[^;]*(?:pass|pwd|password))",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="CRYPTO-002",
            category="auth_crypto",
            severity=Severity.MEDIUM,
            title=LocalizedText("Générateur aléatoire non cryptographique pour un jeton/secret", "Non-Cryptographic PRNG Used for Token or Secret"),
            description=LocalizedText(
                "Math.random(), rand() et mt_rand() sont prévisibles : un attaquant peut deviner un lien de réinitialisation de mot de passe ou un jeton de session.",
                "Math.random(), rand(), and mt_rand() are predictable, allowing attackers to guess password reset tokens or session IDs.",
            ),
            remediation=LocalizedText(
                "Utilisez crypto.randomBytes(32).toString('hex') / crypto.randomUUID() en Node.js, ou bin2hex(random_bytes(32)) en PHP.",
                "Use crypto.randomBytes(32).toString('hex') / crypto.randomUUID() in Node.js, or bin2hex(random_bytes(32)) in PHP.",
            ),
        ),
        pattern=re.compile(
            r"(?:(?:token|secret|session|reset|otp|nonce|apiKey|key)\s*[:=][^;\n]*(?:Math\.random\s*\(|\b(?:mt_)?rand\s*\())",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),

    # === 10. MASS ASSIGNMENT ===
    LineRule(
        meta=RuleMeta(
            rule_id="MASS-001",
            category="mass_assignment",
            severity=Severity.HIGH,
            title=LocalizedText("Mass Assignment : req.body passé directement en base", "Mass Assignment: req.body Passed Directly to DB"),
            description=LocalizedText(
                "Envoyer req.body tel quel à create/update permet à un utilisateur d'ajouter des champs interdits comme role: 'admin' ou isVerified: true.",
                "Passing raw req.body into create/update lets attackers inject privileged fields such as role: 'admin' or isVerified: true.",
            ),
            remediation=LocalizedText(
                "Validez et filtrez explicitement les champs autorisés (ex: schéma Zod ou destructuration const { name, bio } = req.body) avant d'écrire en base.",
                "Validate and pick only allowed fields explicitly (e.g., Zod schema or explicit destructuring) before writing to the database.",
            ),
            stacks=("Node.js",),
        ),
        pattern=re.compile(
            r"\.(?:create|update|updateOne|findByIdAndUpdate|upsert|insertMany)\s*\(\s*(?:\{\s*data\s*:\s*)?req\.body\b"
        ),
        file_matcher=_is_js,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="MASS-002",
            category="mass_assignment",
            severity=Severity.HIGH,
            title=LocalizedText("Mass Assignment PHP / Laravel ($guarded = [] ou $request->all())", "PHP / Laravel Mass Assignment ($guarded = [] or $request->all())"),
            description=LocalizedText(
                "Laisser $guarded = [] ou passer $request->all() dans create()/update() permet à un utilisateur de modifier n'importe quelle colonne du modèle (rôle, solde, etc.).",
                "Setting $guarded = [] or passing $request->all() to create()/update() lets users overwrite any model column (role, balance, etc.).",
            ),
            remediation=LocalizedText(
                "Définissez une liste blanche explicite $fillable = [...] sur le modèle et utilisez $request->validated() ou $request->only([...]).",
                "Define an explicit $fillable = [...] allowlist on the model and use $request->validated() or $request->only([...]).",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(
            r"(?:\$guarded\s*=\s*\[\s*\]|::(?:create|update)\s*\(\s*\$request->all\s*\(\s*\)\s*\)|->update\s*\(\s*\$request->all\s*\(\s*\)\s*\))"
        ),
        file_matcher=_is_php,
    ),

    # === 13. AI PROMPT INJECTION / EXCESSIVE PERMISSIONS ===
    LineRule(
        meta=RuleMeta(
            rule_id="AI-001",
            category="ai_security",
            severity=Severity.HIGH,
            title=LocalizedText("Injection de prompt IA : entrée utilisateur dans le prompt système", "AI Prompt Injection: User Input in System Prompt"),
            description=LocalizedText(
                "Interpoler directement req.body, req.query ou $_POST dans un message de rôle 'system' permet à un visiteur de détourner les instructions de l'IA.",
                "Interpolating raw user input into a 'system' role prompt lets attackers override system instructions and hijack model behavior.",
            ),
            remediation=LocalizedText(
                "Gardez le prompt système strictement statique et placez les données utilisateur uniquement dans un message de rôle 'user' clairement délimité.",
                "Keep the system prompt static and pass untrusted user input strictly in a 'user' message with clear delimiters.",
            ),
        ),
        pattern=re.compile(
            r"role\s*[:=]\s*['\"]system['\"][^\n]*content\s*[:=][^\n]*(?:req\.(?:body|query|params)|\$_(?:POST|GET|REQUEST))",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="AI-002",
            category="ai_security",
            severity=Severity.CRITICAL,
            title=LocalizedText("Sortie IA exécutée directement (eval / shell / SQL)", "AI Output Executed Directly (eval / shell / SQL)"),
            description=LocalizedText(
                "Exécuter la réponse d'un LLM dans eval, exec ou une requête SQL brute transforme une simple injection de prompt en prise de contrôle totale du serveur.",
                "Passing LLM output directly into eval, shell execution, or raw SQL turns a prompt injection into full server compromise (RCE).",
            ),
            remediation=LocalizedText(
                "Ne faites jamais exécuter de code ou de SQL généré par un LLM sans sandbox isolée, validation stricte par schéma et liste blanche d'actions.",
                "Never execute LLM-generated code or raw SQL directly; enforce strict schema validation, allowlisted actions, and isolated sandboxing.",
            ),
        ),
        pattern=re.compile(
            r"\b(?:eval|exec|execSync|shell_exec|\$queryRawUnsafe)\s*\([^;\)]*(?:completion|aiResponse|llmOutput|choices\[0\]|assistantMessage)",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),

    # === 14. DEBUG, EXPOSED INFO & OPEN REDIRECT ===
    LineRule(
        meta=RuleMeta(
            rule_id="DBG-001",
            category="debug_exposure",
            severity=Severity.HIGH,
            title=LocalizedText("Appel phpinfo() exposé dans le code", "Exposed phpinfo() Call"),
            description=LocalizedText(
                "phpinfo() affiche les versions exactes, chemins serveur et variables d'environnement (y compris des clés API ou mots de passe).",
                "phpinfo() leaks exact versions, server paths, and environment variables (often including API keys and credentials).",
            ),
            remediation=LocalizedText(
                "Supprimez définitivement tout appel à phpinfo() avant la mise en production.",
                "Remove all phpinfo() calls completely before deployment.",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"\bphpinfo\s*\(\s*\)"),
        file_matcher=_is_php,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="DBG-002",
            category="debug_exposure",
            severity=Severity.HIGH,
            title=LocalizedText("Mode debug / affichage d'erreurs activé", "Debug Mode / Error Display Enabled"),
            description=LocalizedText(
                "APP_DEBUG=true ou display_errors=1 expose les traces complètes, requêtes SQL et variables d'environnement aux visiteurs en cas d'erreur.",
                "APP_DEBUG=true or display_errors=1 leaks stack traces, SQL queries, and environment variables to visitors on errors.",
            ),
            remediation=LocalizedText(
                "Passez APP_DEBUG=false et display_errors=0 en production, et journalisez les erreurs uniquement côté serveur.",
                "Set APP_DEBUG=false and display_errors=0 in production, logging errors server-side only.",
            ),
        ),
        pattern=re.compile(
            r"(?:^\s*APP_DEBUG\s*=\s*true\b|display_errors\s*=\s*(?:1|On|true)\b|ini_set\s*\(\s*['\"]display_errors['\"]\s*,\s*['\"]?(?:1|On|true))",
            re.IGNORECASE,
        ),
        file_matcher=_is_config_or_env,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="DBG-003",
            category="debug_exposure",
            severity=Severity.MEDIUM,
            title=LocalizedText("Redirection ouverte (Open Redirect)", "Open Redirect Vulnerability"),
            description=LocalizedText(
                "Rediriger vers une URL prise directement dans req.query ou $_GET permet de piéger vos utilisateurs avec des liens de phishing sur votre propre domaine.",
                "Redirecting to a URL taken directly from req.query or $_GET enables phishing attacks using your trusted domain.",
            ),
            remediation=LocalizedText(
                "N'acceptez que des chemins relatifs commençant par '/' (sans '//') ou validez la destination contre une liste blanche d'URLs autorisées.",
                "Only allow relative paths starting with '/' (not '//') or validate destinations against a strict URL allowlist.",
            ),
        ),
        pattern=re.compile(
            r"(?:res\.redirect\s*\(\s*req\.(?:query|body|params)\b|header\s*\(\s*['\"]Location:\s*['\"]\s*\.\s*\$_(?:GET|POST|REQUEST))",
            re.IGNORECASE,
        ),
        file_matcher=_is_source_code,
    ),

    # === 15. DOCKER HARDENING (LINE RULES) ===
    LineRule(
        meta=RuleMeta(
            rule_id="DOCK-002",
            category="docker",
            severity=Severity.MEDIUM,
            title=LocalizedText("Image Docker non figée (:latest)", "Unpinned Docker Base Image (:latest)"),
            description=LocalizedText(
                "Utiliser :latest rend vos déploiements imprévisibles et peut introduire des changements cassants ou des paquets non testés sans prévenir.",
                "Using :latest makes builds non-reproducible and can silently pull breaking changes or untested packages.",
            ),
            remediation=LocalizedText(
                "Figez une version précise et légère (ex: FROM node:22-bookworm-slim ou FROM php:8.3-fpm-alpine).",
                "Pin a specific, minimal version tag (e.g., FROM node:22-bookworm-slim or FROM php:8.3-fpm-alpine).",
            ),
            stacks=("Docker",),
        ),
        pattern=re.compile(r"^\s*FROM\s+\S+:latest\b", re.IGNORECASE),
        file_matcher=is_dockerfile,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="DOCK-003",
            category="docker",
            severity=Severity.CRITICAL,
            title=LocalizedText("Conteneur Docker en mode privilégié (privileged: true)", "Privileged Docker Container (privileged: true)"),
            description=LocalizedText(
                "privileged: true donne au conteneur un accès quasi total au noyau de l'hôte : une faille applicative devient immédiatement une compromission root du VPS.",
                "privileged: true grants near-total host kernel access, turning an app compromise into immediate host root takeover.",
            ),
            remediation=LocalizedText(
                "Supprimez privileged: true et ajoutez cap_drop: [ALL] ainsi que security_opt: [no-new-privileges:true].",
                "Remove privileged: true and add cap_drop: [ALL] along with security_opt: [no-new-privileges:true].",
            ),
            stacks=("Docker",),
        ),
        pattern=re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE),
        file_matcher=is_compose_file,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="DOCK-004",
            category="docker",
            severity=Severity.CRITICAL,
            title=LocalizedText("Socket Docker (/var/run/docker.sock) monté dans un conteneur", "Docker Socket (/var/run/docker.sock) Mounted in Container"),
            description=LocalizedText(
                "Monter /var/run/docker.sock dans un conteneur équivaut à lui donner les droits root complets sur tout le serveur hôte.",
                "Mounting /var/run/docker.sock inside a container is equivalent to granting full root access to the host machine.",
            ),
            remediation=LocalizedText(
                "Retirez le montage de /var/run/docker.sock de votre docker-compose.yml (ou isolez-le derrière un proxy filtré en lecture seule si strictement requis).",
                "Remove the /var/run/docker.sock bind mount from docker-compose.yml (or use a tightly restricted read-only socket proxy only if strictly required).",
            ),
            stacks=("Docker",),
        ),
        pattern=re.compile(r"/var/run/docker\.sock"),
        file_matcher=is_compose_file,
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="DOCK-005",
            category="docker",
            severity=Severity.HIGH,
            title=LocalizedText("Port de base de données / cache exposé publiquement (0.0.0.0)", "Database / Cache Port Exposed Publicly (0.0.0.0)"),
            description=LocalizedText(
                "Publier PostgreSQL (5432), MySQL (3306), MongoDB (27017) ou Redis (6379) sans préfixe 127.0.0.1 contourne souvent le pare-feu avec Docker et expose la base sur Internet.",
                "Publishing PostgreSQL (5432), MySQL (3306), MongoDB (27017), or Redis (6379) without 127.0.0.1: often bypasses host firewalls and exposes the DB to the Internet.",
            ),
            remediation=LocalizedText(
                "Supprimez la publication du port (utilisez le réseau interne Docker) ou liez-le uniquement en local : '127.0.0.1:5432:5432'.",
                "Remove the host port mapping (use internal Docker networking) or bind strictly to localhost: '127.0.0.1:5432:5432'.",
            ),
            stacks=("Docker",),
        ),
        pattern=re.compile(
            r"^\s*-\s*['\"]?(?:0\.0\.0\.0:)?(?:5432|3306|27017|6379):(?:5432|3306|27017|6379)['\"]?"
        ),
        file_matcher=is_compose_file,
    ),

    # === 1b. CLIENT-EXPOSED SECRETS (NEXT_PUBLIC / VITE / REACT_APP) ===
    LineRule(
        meta=RuleMeta(
            rule_id="SEC-010",
            category="secrets",
            severity=Severity.CRITICAL,
            title=LocalizedText(
                "Secret exposé côté client (NEXT_PUBLIC_ / VITE_ / REACT_APP_)",
                "Client-Exposed Secret (NEXT_PUBLIC_ / VITE_ / REACT_APP_)",
            ),
            description=LocalizedText(
                "Toute variable préfixée par NEXT_PUBLIC_, VITE_ ou REACT_APP_ est intégrée en clair dans le bundle JavaScript envoyé au navigateur : n'importe quel visiteur peut la lire.",
                "Any variable prefixed with NEXT_PUBLIC_, VITE_, or REACT_APP_ is bundled in plaintext into browser JavaScript where any visitor can read it.",
            ),
            remediation=LocalizedText(
                "Retirez le préfixe public (NEXT_PUBLIC_/VITE_/REACT_APP_), révoquez la clé exposée et utilisez cette variable uniquement côté serveur (API Route / Server Component / backend).",
                "Remove the public prefix (NEXT_PUBLIC_/VITE_/REACT_APP_), rotate the exposed secret, and access it strictly server-side.",
            ),
            is_secret=True,
        ),
        pattern=re.compile(
            r"(?:\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]*(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|DB_PASS|DATABASE_URL|PASSWORD)[A-Z0-9_]*\s*[:=]\s*(?!\s*(?:$|['\"]\s*['\"]))|\b(?:NEXT_PUBLIC|VITE|REACT_APP)_[A-Z0-9_]+\s*[:=]\s*['\"]?(?:sk_live_|sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}))"
        ),
        file_matcher=_is_code_or_env,
        skip_comments=False,
    ),

    # === 15b. DOCKER COMPOSE HARDCODED PASSWORDS ===
    LineRule(
        meta=RuleMeta(
            rule_id="DOCK-006",
            category="docker",
            severity=Severity.CRITICAL,
            title=LocalizedText(
                "Mot de passe de base de données / Redis en dur dans docker-compose",
                "Hardcoded Database / Redis Password in docker-compose",
            ),
            description=LocalizedText(
                "Écrire un mot de passe littéral (POSTGRES_PASSWORD, MYSQL_ROOT_PASSWORD, REDIS_PASSWORD...) dans docker-compose.yml expose les accès base de données dans le dépôt Git.",
                "Hardcoding literal database/Redis passwords in docker-compose.yml exposes database credentials in version control.",
            ),
            remediation=LocalizedText(
                "Remplacez la valeur en dur par une interpolation d'environnement (ex: POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}) ou utilisez Docker secrets, et changez le mot de passe.",
                "Replace the literal password with environment interpolation (e.g., POSTGRES_PASSWORD: ${POSTGRES_PASSWORD}) or Docker secrets, and rotate the password.",
            ),
            stacks=("Docker",),
            is_secret=True,
        ),
        pattern=re.compile(
            r"^\s*(?:-\s*['\"]?)?(?:POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|MYSQL_PASSWORD|REDIS_PASSWORD|MONGO_INITDB_ROOT_PASSWORD)\s*[:=]\s*['\"]?(?!\$|\s*$|['\"]?\s*$)(?!['\"]?\$)[^\s'\"#]{3,}",
            re.IGNORECASE,
        ),
        file_matcher=is_compose_file,
        skip_comments=True,
    ),

    # === 16b. WORDPRESS SECURITY ===
    LineRule(
        meta=RuleMeta(
            rule_id="WP-001",
            category="sqli",
            severity=Severity.CRITICAL,
            title=LocalizedText(
                "Injection SQL WordPress ($wpdb sans prepare())",
                "WordPress SQL Injection ($wpdb without prepare())",
            ),
            description=LocalizedText(
                "Appeler $wpdb->query/get_results/get_row/get_var avec une variable PHP interpolée ou concaténée sans $wpdb->prepare() expose la base WordPress à une injection SQL complète.",
                "Calling $wpdb->query/get_results/get_row/get_var with interpolated or concatenated PHP variables without $wpdb->prepare() exposes WordPress to SQL injection.",
            ),
            remediation=LocalizedText(
                "Enveloppez toujours la requête dans $wpdb->prepare() avec des marqueurs typés (%d, %s) : $wpdb->get_results($wpdb->prepare('SELECT * FROM ... WHERE id = %d', $id)).",
                "Always wrap queries in $wpdb->prepare() with typed placeholders (%d, %s): $wpdb->get_results($wpdb->prepare('SELECT * FROM ... WHERE id = %d', $id)).",
            ),
            stacks=("PHP", "WordPress"),
        ),
        pattern=re.compile(
            r"\$wpdb->(?:query|get_results|get_row|get_var)\s*\([^;\)]*(?:\"(?:[^\"]*\$[a-zA-Z_])|['\"][^'\"]*['\"]\s*\.\s*\$)",
            re.IGNORECASE,
        ),
        file_matcher=_is_php,
        exclude_pattern=re.compile(r"\$wpdb->prepare\s*\(", re.IGNORECASE),
    ),
    LineRule(
        meta=RuleMeta(
            rule_id="WP-002",
            category="debug_exposure",
            severity=Severity.HIGH,
            title=LocalizedText(
                "Mode debug WordPress activé (WP_DEBUG = true)",
                "WordPress Debug Mode Enabled (WP_DEBUG = true)",
            ),
            description=LocalizedText(
                "Laisser WP_DEBUG à true en production affiche les erreurs PHP, chemins serveur et requêtes SQL aux visiteurs.",
                "Leaving WP_DEBUG set to true in production exposes PHP errors, server paths, and SQL queries to visitors.",
            ),
            remediation=LocalizedText(
                "Passez define('WP_DEBUG', false); dans wp-config.php en production (et désactivez WP_DEBUG_DISPLAY).",
                "Set define('WP_DEBUG', false); in wp-config.php for production (and keep WP_DEBUG_DISPLAY disabled).",
            ),
            stacks=("PHP", "WordPress"),
        ),
        pattern=re.compile(r"\bdefine\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*true\s*\)", re.IGNORECASE),
        file_matcher=_is_php,
    ),

    # === 16. EXTRA CRITICAL CHECKS ===
    LineRule(
        meta=RuleMeta(
            rule_id="HDR-002",
            category="rce",
            severity=Severity.HIGH,
            title=LocalizedText("Écrasement de variables PHP via extract() sur entrée utilisateur", "PHP Variable Overwrite via extract() on User Input"),
            description=LocalizedText(
                "extract($_GET/$_POST/$_REQUEST) permet à un attaquant d'écraser n'importe quelle variable locale (comme $isAdmin ou $userId).",
                "extract($_GET/$_POST/$_REQUEST) lets an attacker overwrite arbitrary local variables (such as $isAdmin or $userId).",
            ),
            remediation=LocalizedText(
                "Supprimez extract() et lisez explicitement chaque champ attendu ($name = $_POST['name'] ?? '').",
                "Remove extract() and read each expected key explicitly ($name = $_POST['name'] ?? '').",
            ),
            stacks=("PHP",),
        ),
        pattern=re.compile(r"\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)\b"),
        file_matcher=_is_php,
    ),
]


# ---------------------------------------------------------------------------
# Structural (file-level & project-level) rules metadata
# ---------------------------------------------------------------------------

STRUCTURAL_RULES: dict[str, RuleMeta] = {
    "SEC-008": RuleMeta(
        rule_id="SEC-008",
        category="secrets",
        severity=Severity.CRITICAL,
        title=LocalizedText("Fichier .env non ignoré par .gitignore", ".env File Not Ignored in .gitignore"),
        description=LocalizedText(
            "Un fichier .env présent sans règle correspondante dans .gitignore risque d'être poussé sur GitHub avec tous vos secrets de production.",
            "A .env file without a matching .gitignore entry can easily be committed to Git with all production secrets.",
        ),
        remediation=LocalizedText(
            "Ajoutez '.env' et '.env.*' (avec '!.env.example') dans .gitignore, et vérifiez qu'aucun .env n'est déjà suivi par Git (git rm --cached .env).",
            "Add '.env' and '.env.*' (with '!.env.example') to .gitignore, and untrack any committed .env (git rm --cached .env).",
        ),
        is_secret=True,
    ),
    "CORS-001": RuleMeta(
        rule_id="CORS-001",
        category="cors",
        severity=Severity.HIGH,
        title=LocalizedText("CORS permissif (origin: */true) combiné à credentials: true", "Permissive CORS (origin: */true) Combined with credentials: true"),
        description=LocalizedText(
            "Autoriser n'importe quelle origine tout en envoyant les cookies/identifiants (credentials: true) permet à un site malveillant d'agir en tant qu'utilisateur connecté.",
            "Allowing any origin alongside credentials: true lets malicious websites make authenticated requests as your users.",
        ),
        remediation=LocalizedText(
            "Remplacez origin: true / '*' par une liste stricte de vos domaines exacts (ex: origin: ['https://mon-site.fr']).",
            "Replace origin: true / '*' with an explicit allowlist of exact trusted origins (e.g., origin: ['https://example.com']).",
        ),
    ),
    "UPLOAD-001": RuleMeta(
        rule_id="UPLOAD-001",
        category="file_upload",
        severity=Severity.HIGH,
        title=LocalizedText("Upload Multer sans limite de taille ni filtre de type", "Multer File Upload Without Size Limits or File Filter"),
        description=LocalizedText(
            "Un upload multer() sans limits ni fileFilter permet de saturer le disque (DoS) ou d'envoyer des fichiers dangereux (HTML/SVG/exécutables).",
            "Configuring multer() without limits and fileFilter allows disk exhaustion (DoS) or uploading dangerous file types (HTML/SVG/executables).",
        ),
        remediation=LocalizedText(
            "Configurez limits: { fileSize: 5 * 1024 * 1024 } et un fileFilter par liste blanche MIME, renommez les fichiers aléatoirement et réencodez les images (sharp).",
            "Configure limits: { fileSize: 5 * 1024 * 1024 } and an explicit MIME allowlist fileFilter, randomize filenames, and re-encode images (sharp).",
        ),
        stacks=("Node.js",),
    ),
    "UPLOAD-002": RuleMeta(
        rule_id="UPLOAD-002",
        category="file_upload",
        severity=Severity.HIGH,
        title=LocalizedText("Upload PHP (move_uploaded_file) sans contrôle d'extension/MIME", "PHP File Upload (move_uploaded_file) Without Extension/MIME Allowlist"),
        description=LocalizedText(
            "Déplacer un fichier uploadé sans vérifier son type MIME réel (finfo) et son extension permet à un attaquant d'envoyer un webshell .php et de prendre le contrôle du serveur.",
            "Moving uploaded files without validating real MIME type (finfo) and extension lets attackers upload a .php webshell for full RCE.",
        ),
        remediation=LocalizedText(
            "Vérifiez le MIME réel via finfo_file(), imposez une liste blanche stricte d'extensions, générez un nom aléatoire (random_bytes) et stockez hors du dossier exécutable PHP.",
            "Validate real MIME via finfo_file(), enforce a strict extension allowlist, generate random filenames, and store outside PHP-executable webroot.",
        ),
        stacks=("PHP",),
    ),
    "HOOK-001": RuleMeta(
        rule_id="HOOK-001",
        category="webhooks",
        severity=Severity.HIGH,
        title=LocalizedText("Route webhook sans vérification de signature détectée", "Webhook Handler Without Detected Signature Verification"),
        description=LocalizedText(
            "Un endpoint webhook sans contrôle de signature cryptographique (HMAC / Stripe constructEvent) peut être appelé par n'importe qui pour simuler un paiement ou un événement.",
            "A webhook endpoint without cryptographic signature verification (HMAC / Stripe constructEvent) can be spoofed by anyone to fake payments or events.",
        ),
        remediation=LocalizedText(
            "Vérifiez systématiquement la signature sur le corps brut de la requête avec une comparaison à temps constant (timingSafeEqual / hash_equals / stripe.webhooks.constructEvent).",
            "Verify the cryptographic signature over the raw request body using constant-time comparison (timingSafeEqual / hash_equals / stripe.webhooks.constructEvent).",
        ),
    ),
    "DBG-004": RuleMeta(
        rule_id="DBG-004",
        category="debug_exposure",
        severity=Severity.CRITICAL,
        title=LocalizedText("Fichier sensible ou dump SQL exposé dans le projet/webroot", "Sensitive File or SQL Dump Exposed in Repo/Webroot"),
        description=LocalizedText(
            "Des sauvegardes (.sql, .bak, .sqlite) ou un .env dans public/ peuvent être téléchargés directement par n'importe quel visiteur ou fuiter via Git.",
            "Database dumps (.sql, .bak, .sqlite) or .env files inside public/ can be downloaded directly by visitors or leaked through Git.",
        ),
        remediation=LocalizedText(
            "Supprimez ces fichiers du dépôt et du dossier public/, ajoutez-les à .gitignore et stockez les sauvegardes dans un stockage privé chiffré.",
            "Remove these files from the repository and public/ webroot, add them to .gitignore, and store backups in private encrypted storage.",
        ),
    ),
    "DOCK-001": RuleMeta(
        rule_id="DOCK-001",
        category="docker",
        severity=Severity.HIGH,
        title=LocalizedText("Dockerfile exécuté en root (instruction USER absente)", "Dockerfile Runs as root (Missing USER Instruction)"),
        description=LocalizedText(
            "Sans instruction USER, le processus applicatif tourne en root dans le conteneur, ce qui aggrave fortement l'impact en cas d'intrusion ou d'évasion.",
            "Without a USER instruction, the application runs as root inside the container, significantly increasing impact if compromised.",
        ),
        remediation=LocalizedText(
            "Créez un utilisateur dédié non privilégié (ou utilisez USER node / USER www-data) avant CMD/ENTRYPOINT.",
            "Create a dedicated non-root user (or use USER node / USER www-data) before CMD/ENTRYPOINT.",
        ),
        stacks=("Docker",),
    ),
    "SEC-009": RuleMeta(
        rule_id="SEC-009",
        category="secrets",
        severity=Severity.CRITICAL,
        title=LocalizedText(
            "Fichier de clé privée ou certificat (.pem / .key / id_rsa) dans le projet",
            "Private Key or Certificate File (.pem / .key / id_rsa) Committed in Project",
        ),
        description=LocalizedText(
            "Un fichier de clé privée (.pem, .key, id_rsa, id_ed25519, .p12, .pfx) présent dans le dépôt risque d'être publié ou volé, compromettant immédiatement vos accès SSH, TLS ou signatures.",
            "A private key file (.pem, .key, id_rsa, id_ed25519, .p12, .pfx) inside the project risks accidental exposure, compromising SSH, TLS, or signing security.",
        ),
        remediation=LocalizedText(
            "Supprimez immédiatement ce fichier du dépôt, ajoutez *.pem, *.key, *.p12, *.pfx et id_rsa* à .gitignore, régénérez la paire de clés et stockez la clé privée hors du code.",
            "Remove this file from the repository immediately, add *.pem, *.key, *.p12, *.pfx, and id_rsa* to .gitignore, rotate the key pair, and store private keys outside the codebase.",
        ),
        is_secret=True,
    ),
    "AUTH-003": RuleMeta(
        rule_id="AUTH-003",
        category="auth_crypto",
        severity=Severity.HIGH,
        title=LocalizedText(
            "Route ou contrôleur /admin sans garde d'authentification détectée",
            "Unprotected /admin Route or Controller (No Auth Guard Detected)",
        ),
        description=LocalizedText(
            "Une route d'administration exposée sans vérification explicite de session, de jeton et de rôle administrateur côté serveur peut permettre à n'importe quel visiteur d'accéder aux fonctions sensibles.",
            "An admin route exposed without explicit server-side authentication and role checks can allow unauthorized visitors to access privileged operations.",
        ),
        remediation=LocalizedText(
            "Ajoutez une vérification stricte d'authentification et de rôle administrateur côté serveur (Next.js: getServerSession/auth() + vérification de rôle ; NestJS: @UseGuards(JwtAuthGuard, RolesGuard) ; Express: middleware d'auth dédié ; PHP: vérification $_SESSION/current_user_can/Gate).",
            "Enforce explicit server-side authentication and admin role authorization (Next.js: getServerSession/auth() + role check; NestJS: @UseGuards(JwtAuthGuard, RolesGuard); Express: auth/admin middleware; PHP: $_SESSION/current_user_can/Gate check).",
        ),
    ),
    "HDR-001": RuleMeta(
        rule_id="HDR-001",
        category="headers",
        severity=Severity.MEDIUM,
        title=LocalizedText("Application Express sans middleware d'en-têtes de sécurité (Helmet)", "Express App Without Security Headers Middleware (Helmet)"),
        description=LocalizedText(
            "Sans en-têtes de sécurité (CSP, X-Content-Type-Options, HSTS, X-Frame-Options), votre site est plus vulnérable au clickjacking et au sniffing MIME.",
            "Without security headers (CSP, X-Content-Type-Options, HSTS, X-Frame-Options), your app is more exposed to clickjacking and MIME sniffing.",
        ),
        remediation=LocalizedText(
            "Installez et activez helmet() (app.use(helmet())) dès l'initialisation d'Express, ou définissez explicitement CSP, HSTS et X-Content-Type-Options.",
            "Enable helmet() (app.use(helmet())) during Express initialization, or explicitly set CSP, HSTS, and X-Content-Type-Options headers.",
        ),
        stacks=("Node.js",),
    ),
}


def total_rules_count() -> int:
    return len(LINE_RULES) + len(STRUCTURAL_RULES)


def _make_finding(
    meta: RuleMeta,
    rel_path: str,
    line: int,
    raw_line: Optional[str],
    lang: str,
) -> Finding:
    snippet = None
    if raw_line is not None:
        snippet = safe_snippet(raw_line, is_secret=meta.is_secret, lang=lang)
    return Finding(
        rule_id=meta.rule_id,
        category=meta.category,
        severity=meta.severity,
        file_path=rel_path,
        line=line,
        title=meta.title,
        description=meta.description,
        remediation=meta.remediation,
        snippet=snippet,
        is_secret=meta.is_secret,
    )


def _is_safe_ld_json_script(lines: list[str], idx_zero: int) -> bool:
    """Return True if dangerouslySetInnerHTML is inside an escaped application/ld+json script tag."""
    tag_window = "\n".join(lines[max(0, idx_zero - 5) : min(len(lines), idx_zero + 4)])
    if "application/ld+json" not in tag_window:
        return False
    prep_window = "\n".join(lines[max(0, idx_zero - 25) : min(len(lines), idx_zero + 4)])
    return (
        "JSON.stringify" in prep_window
        and bool(re.search(r"\.replace\s*\(\s*/</g|\.replaceAll\s*\(\s*['\"]<['\"]", prep_window))
    )


def run_line_rules(path: Path, rel_path: str, content: str, lang: str) -> list[Finding]:
    findings: list[Finding] = []
    applicable = [
        r
        for r in LINE_RULES
        if r.file_matcher(path)
        and (r.file_content_required is None or bool(r.file_content_required.search(content)))
    ]
    if not applicable:
        return findings

    lines = content.splitlines()
    for idx, line in enumerate(lines, start=1):
        is_comment = _is_comment_line(line)
        for rule in applicable:
            if rule.skip_comments and is_comment:
                continue
            if rule.pattern.search(line):
                if rule.exclude_pattern and rule.exclude_pattern.search(line):
                    continue
                if rule.meta.rule_id == "XSS-001" and _is_safe_ld_json_script(lines, idx - 1):
                    continue
                findings.append(_make_finding(rule.meta, rel_path, idx, line, lang))
    return findings


def run_file_structural_rules(path: Path, rel_path: str, content: str, lang: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = content.splitlines()

    # DOCK-001: Dockerfile missing USER
    if is_dockerfile(path):
        has_from = any(re.match(r"^\s*FROM\s+", ln, re.IGNORECASE) for ln in lines)
        has_user = any(
            re.match(r"^\s*USER\s+(?!root\b|0\b)\S+", ln, re.IGNORECASE)
            for ln in lines
        )
        if has_from and not has_user:
            findings.append(_make_finding(STRUCTURAL_RULES["DOCK-001"], rel_path, 1, None, lang))

    # CORS-001: origin: true/* + credentials: true in same file
    if _is_source_code(path):
        has_permissive_origin = re.search(
            r"(?:origin\s*:\s*(?:true|['\"]\*['\"])|Access-Control-Allow-Origin['\"\s:,]+\*)",
            content,
            re.IGNORECASE,
        )
        has_credentials = re.search(
            r"(?:credentials\s*:\s*true|Access-Control-Allow-Credentials['\"\s:,]+true)",
            content,
            re.IGNORECASE,
        )
        if has_permissive_origin and has_credentials:
            line_no = content[: has_permissive_origin.start()].count("\n") + 1
            raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
            findings.append(_make_finding(STRUCTURAL_RULES["CORS-001"], rel_path, line_no, raw_ln, lang))

    # UPLOAD-001: multer() without limits or fileFilter
    if _is_js(path):
        m_multer = re.search(r"\bmulter\s*\(", content)
        if m_multer:
            has_limits = bool(re.search(r"\blimits\s*:", content))
            has_filter = bool(re.search(r"\bfileFilter\s*:", content))
            if not (has_limits and has_filter):
                line_no = content[: m_multer.start()].count("\n") + 1
                raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                findings.append(_make_finding(STRUCTURAL_RULES["UPLOAD-001"], rel_path, line_no, raw_ln, lang))

        # HDR-001: Express app without helmet or security headers
        m_express = re.search(r"=\s*express\s*\(\s*\)", content)
        if m_express:
            has_helmet = bool(
                re.search(
                    r"\bhelmet\b|X-Content-Type-Options|Content-Security-Policy",
                    content,
                    re.IGNORECASE,
                )
            )
            if not has_helmet:
                line_no = content[: m_express.start()].count("\n") + 1
                raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                findings.append(_make_finding(STRUCTURAL_RULES["HDR-001"], rel_path, line_no, raw_ln, lang))

    # UPLOAD-002: PHP move_uploaded_file without MIME/extension allowlist
    if _is_php(path):
        m_upload = re.search(r"\bmove_uploaded_file\s*\(", content)
        if m_upload:
            has_mime_check = bool(
                re.search(r"finfo_file|mime_content_type|getimagesize", content, re.IGNORECASE)
            )
            has_ext_allow = bool(
                re.search(r"in_array\s*\([^;]*(?:ext|extension|mime)", content, re.IGNORECASE)
            )
            if not (has_mime_check and has_ext_allow):
                line_no = content[: m_upload.start()].count("\n") + 1
                raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                findings.append(_make_finding(STRUCTURAL_RULES["UPLOAD-002"], rel_path, line_no, raw_ln, lang))

    # HOOK-001: Webhook route handler without signature verification
    # Skip JSX/TSX UI/doc components and unit test files; strip comments before matching.
    if _is_source_code(path) and path.suffix.lower() not in {".jsx", ".tsx"} and not is_test_file(path):
        # Preserve newlines while blanking out block & single-line comments so line numbers stay exact
        stripped_content = re.sub(
            r"/\*[\s\S]*?\*/",
            lambda m: "\n" * m.group(0).count("\n"),
            content,
        )
        stripped_content = re.sub(r"(?<!:)//[^\n]*", "", stripped_content)

        m_hook = None
        if _is_js(path):
            m_hook = re.search(
                r"(?:@Post\s*\([^)]*webhook|(?:app|router)\.(?:post|put|all|use)\s*\([^)]*webhook)",
                stripped_content,
                re.IGNORECASE,
            )
            if m_hook is None and "webhook" in rel_path.lower():
                m_hook = re.search(
                    r"export\s+(?:async\s+)?function\s+POST\b",
                    stripped_content,
                )
        elif _is_php(path):
            m_hook = re.search(
                r"(?:Route::(?:post|any|match)\s*\([^)]*webhook|#\[Route\([^\]]*webhook|\bfunction\s+\w*webhook\w*)",
                stripped_content,
                re.IGNORECASE,
            )

        if m_hook:
            has_sig_verify = bool(
                re.search(
                    r"constructEvent|createHmac|hash_hmac|timingSafeEqual|hash_equals|verifySignature|stripe-signature|x-hub-signature",
                    stripped_content,
                    re.IGNORECASE,
                )
            )
            if not has_sig_verify:
                line_no = stripped_content[: m_hook.start()].count("\n") + 1
                raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                findings.append(_make_finding(STRUCTURAL_RULES["HOOK-001"], rel_path, line_no, raw_ln, lang))

    # AUTH-003: Unprotected /admin routes & controllers
    if _is_source_code(path) and path.suffix.lower() not in {".jsx", ".tsx"} and not is_test_file(path):
        stripped_admin = re.sub(
            r"/\*[\s\S]*?\*/",
            lambda m: "\n" * m.group(0).count("\n"),
            content,
        )
        stripped_admin = re.sub(r"(?<!:)//[^\n]*", "", stripped_admin)
        rel_lower = rel_path.lower()

        if _is_js(path):
            # 1) Next.js App Router / Pages Router admin API routes
            is_next_admin_api = bool(
                re.search(
                    r"(?:^|/)app/api/admin/.*route\.(?:ts|js|mts|mjs)$|(?:^|/)pages/api/admin/.*\.(?:ts|js)$",
                    rel_lower,
                )
            )
            if is_next_admin_api:
                has_auth = bool(
                    re.search(
                        r"getServerSession|\bauth\s*\(|currentUser|requireAdmin|isAdmin|getAdmin\w*\s*\(|verifyAdmin\w*\s*\(|checkAdmin\w*\s*\(|verifyJwt|jwt\.verify|Authorization|x-api-key|\bsession\b|\brole\b",
                        stripped_admin,
                        re.IGNORECASE,
                    )
                )
                if not has_auth:
                    findings.append(_make_finding(STRUCTURAL_RULES["AUTH-003"], rel_path, 1, None, lang))

            # 2) NestJS @Controller(...admin...) without @UseGuards(
            m_nest_admin = re.search(r"@Controller\s*\([^)]*admin", stripped_admin, re.IGNORECASE)
            if m_nest_admin and not re.search(r"@UseGuards\s*\(", stripped_admin):
                line_no = stripped_admin[: m_nest_admin.start()].count("\n") + 1
                raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                findings.append(_make_finding(STRUCTURAL_RULES["AUTH-003"], rel_path, line_no, raw_ln, lang))

            # 3) Express app/router.(get|post|put|patch|delete)('/admin...', (req, res) => ...) without middleware/auth
            m_exp_admin = re.search(
                r"(?:app|router)\.(?:get|post|put|patch|delete)\s*\(\s*['\"]/admin[^'\"]*['\"]\s*,\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>",
                stripped_admin,
                re.IGNORECASE,
            )
            if m_exp_admin:
                has_exp_guard = bool(
                    re.search(
                        r"(?:app|router)\.use\s*\([^)]*(?:auth|admin|guard|protect|verify|session)|jwt\.verify|requireAdmin|isAdmin|getAdmin\w*\s*\(|verifyAdmin\w*\s*\(|checkAdmin\w*\s*\(|getServerSession|\breq\.user\b",
                        stripped_admin,
                        re.IGNORECASE,
                    )
                )
                if not has_exp_guard:
                    line_no = stripped_admin[: m_exp_admin.start()].count("\n") + 1
                    raw_ln = lines[line_no - 1] if 0 <= line_no - 1 < len(lines) else None
                    findings.append(_make_finding(STRUCTURAL_RULES["AUTH-003"], rel_path, line_no, raw_ln, lang))

        elif _is_php(path):
            # 4) PHP files under admin/ executing DB/write logic without auth/session checks
            if re.search(r"(?:^|/)admin/.+\.php$", rel_lower):
                has_admin_logic = bool(
                    re.search(r"\$pdo|mysqli_|\$wpdb|DB::|\b(?:DELETE|UPDATE|INSERT)\b|\$_POST", stripped_admin, re.IGNORECASE)
                )
                has_php_auth = bool(
                    re.search(r"\$_SESSION|\bauth\b|is_admin|current_user_can|Gate::|middleware", stripped_admin, re.IGNORECASE)
                )
                if has_admin_logic and not has_php_auth:
                    findings.append(_make_finding(STRUCTURAL_RULES["AUTH-003"], rel_path, 1, None, lang))

    return findings


def run_project_structural_rules(root: Path, files: list[Path], lang: str) -> list[Finding]:
    findings: list[Finding] = []

    # Check .gitignore entries for .env
    gitignore_path = root / ".gitignore"
    gitignore_text = ""
    if gitignore_path.is_file():
        try:
            gitignore_text = gitignore_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            gitignore_text = ""
    env_ignored = bool(re.search(r"^\s*\.env(?:\*|\.\*)?\s*$", gitignore_text, re.MULTILINE))

    public_dirs = {"public", "static", "www", "htdocs", "webroot", "web"}
    sensitive_exts = {".sql", ".sqlite", ".sqlite3", ".bak", ".dump"}
    migration_markers = (
        "prisma/migrations/",
        "prisma/rollback/",
        "migrations/",
        "db/migrate/",
        "database/migrations/",
    )

    for f in files:
        rel = f.relative_to(root).as_posix()
        rel_lower = rel.lower()
        parts_lower = {part.lower() for part in f.relative_to(root).parts[:-1]}

        # SEC-008: .env present and not ignored
        if is_env_file(f) and not is_env_example(f):
            if not env_ignored:
                findings.append(_make_finding(STRUCTURAL_RULES["SEC-008"], rel, 1, None, lang))
            if parts_lower & public_dirs:
                findings.append(_make_finding(STRUCTURAL_RULES["DBG-004"], rel, 1, None, lang))

        # SEC-009: Private key / certificate files committed in project (never read contents)
        key_exts = {".pem", ".key", ".p12", ".pfx"}
        key_names = {"id_rsa", "id_ed25519", "id_ecdsa", "id_dsa"}
        if f.suffix.lower() in key_exts or f.name.lower() in key_names:
            findings.append(_make_finding(STRUCTURAL_RULES["SEC-009"], rel, 1, None, lang))

        # DBG-004: Only flag .sql/.dump/.bak/.sqlite files inside webroot/public directories,
        # and never flag database migration directories.
        if f.suffix.lower() in sensitive_exts:
            is_migration = any(
                rel_lower.startswith(m) or ("/" + m) in rel_lower
                for m in migration_markers
            )
            if not is_migration and (parts_lower & public_dirs):
                findings.append(_make_finding(STRUCTURAL_RULES["DBG-004"], rel, 1, None, lang))

    return findings
