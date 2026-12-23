"""Prepared customer wording for each vulnerability family.

It is general on purpose. A customer learns the kind of risk and what to do now, but not
where the code is or how to attack it.
"""

from dataclasses import dataclass

from ..models.finding import VulnerabilityFamily as Family

_UPDATES = "Follow this advisory for updates before changing or replacing the package."


@dataclass(frozen=True)
class Wording:
    name: str
    problem: str  # completes "<package> <version> may ..."
    impact: str
    affected: str  # completes "You may be affected if ..."
    actions: tuple[str, ...]


WORDING = {
    Family.COMMAND_INJECTION: Wording(
        name="command injection",
        problem="pass untrusted input to an operating system command",
        impact="An attacker could run commands with the permissions of your application.",
        affected="text from users or other outside sources reaches this package",
        actions=(
            "Do not pass untrusted text to this package. If you must, accept only known values.",
            "Run the application with the lowest permissions it needs.",
            "Watch for unexpected processes started by the application.",
        ),
    ),
    Family.CODE_INJECTION: Wording(
        name="code injection",
        problem="treat untrusted input as code",
        impact="An attacker could run code inside your application.",
        affected="expressions, templates or other text from outside sources reach this package",
        actions=(
            "Do not pass untrusted text to this package. If you must, accept only known values.",
            "Run the application with the lowest permissions it needs.",
        ),
    ),
    Family.PATH_TRAVERSAL: Wording(
        name="path traversal",
        problem="read or write files outside the intended folder",
        impact="An attacker could read, replace or create files that your application can access.",
        affected="file names, paths or archives from outside sources reach this package",
        actions=(
            "Accept file names, paths and archives only from sources you trust.",
            "Check that each final path is inside the intended folder.",
            "Limit which folders the application can read and write.",
        ),
    ),
    Family.SSRF: Wording(
        name="server-side request forgery",
        problem="send network requests to addresses chosen by an attacker",
        impact="An attacker could reach internal services through your application.",
        affected="web addresses or host names from outside sources reach this package",
        actions=(
            "Allow requests only to hosts you have approved.",
            "Block the application's access to internal networks and cloud metadata services.",
        ),
    ),
    Family.SQL_INJECTION: Wording(
        name="SQL injection",
        problem="place untrusted input in a database query",
        impact="An attacker could read or change data in your database.",
        affected="text from outside sources reaches this package as part of a query",
        actions=(
            "Pass untrusted values only as query parameters, never as query text or column names.",
            "Give the application's database account the lowest permissions it needs.",
        ),
    ),
    Family.CROSS_SITE_SCRIPTING: Wording(
        name="cross-site scripting",
        problem="place untrusted input in a web page without making it safe",
        impact="An attacker could run scripts in the browsers of your users.",
        affected="content from outside sources is shown in web pages through this package",
        actions=(
            "Escape or sanitize untrusted content separately before it is shown.",
            "Use a strict Content Security Policy.",
        ),
    ),
    Family.UNSAFE_DESERIALIZATION: Wording(
        name="unsafe deserialization",
        problem="run code while it loads data",
        impact="An attacker who supplies the data could run code inside your application.",
        affected="this package loads files or data that someone else can supply or change",
        actions=(
            "Load data with this package only if you created it and nobody else can change it.",
            "For data from others, use a format that holds only data, such as JSON.",
            "Run the application with the lowest permissions it needs.",
        ),
    ),
    Family.PROTOTYPE_POLLUTION: Wording(
        name="prototype pollution",
        problem="let untrusted input change properties shared by all JavaScript objects",
        impact="An attacker could change how your application behaves, or make it stop working.",
        affected="objects, keys or property paths from outside sources reach this package",
        actions=(
            "Accept only expected property names from outside sources.",
            "Consider running Node.js with --disable-proto=delete, after testing it.",
        ),
    ),
    Family.REGEX_DENIAL_OF_SERVICE: Wording(
        name="denial of service through slow text matching",
        problem="take a very long time to process some text",
        impact="An attacker could make your application slow or unavailable.",
        affected="text from outside sources reaches this package without a length limit",
        actions=(
            "Limit the length of untrusted text before it reaches this package.",
            "Set time limits for requests.",
        ),
    ),
    Family.DENIAL_OF_SERVICE: Wording(
        name="denial of service",
        problem="use far too much time or memory on some input",
        impact="An attacker could make your application slow or unavailable.",
        affected="data from outside sources reaches this package without a size limit",
        actions=(
            "Limit the size of untrusted data before it reaches this package.",
            "Set time and memory limits for requests.",
        ),
    ),
    Family.AUTHORIZATION_BYPASS: Wording(
        name="authorization bypass",
        problem="allow an action without the right permission check",
        impact="An attacker could use functions or data they should not have access to.",
        affected="you rely on this package to decide who may do what",
        actions=(
            "Check permissions in your own application too, and not only through this package.",
            "Review access logs for actions that should have been refused.",
        ),
    ),
    Family.CRYPTOGRAPHIC_VERIFICATION: Wording(
        name="weak cryptographic verification",
        problem="accept data that it should refuse as invalid",
        impact="An attacker could present forged data, tokens or signatures as genuine.",
        affected="you rely on this package to verify signatures, tokens or certificates",
        actions=(
            "Verify important signatures, tokens or certificates with a second, independent check.",
            "Set the accepted algorithms and keys explicitly.",
        ),
    ),
    Family.INFORMATION_DISCLOSURE: Wording(
        name="information disclosure",
        problem="reveal information that should stay private",
        impact="An attacker could learn sensitive data handled by your application.",
        affected="this package handles sensitive data",
        actions=(
            "Avoid passing secrets or personal data to this package where possible.",
            "Check what logs, error messages and responses contain.",
        ),
    ),
    Family.OTHER: Wording(
        name="security weakness",
        problem="handle untrusted input in an unsafe way",
        impact="The impact depends on how your application uses the package.",
        affected="data from outside sources reaches this package",
        actions=(
            "Do not pass untrusted data to this package where possible.",
            "Run the application with the lowest permissions it needs.",
        ),
    ),
}
WORDING = {
    family: Wording(w.name, w.problem, w.impact, w.affected, (*w.actions, _UPDATES))
    for family, w in WORDING.items()
}
