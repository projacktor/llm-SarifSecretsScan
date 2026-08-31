"""Triage SARIF secret findings with a local Ollama model."""

import argparse
import json
import linecache
import os
from pathlib import Path

from openai import APIError, OpenAI
from pysarif import load_from_file

CONTEXT_LINES = 5
DEFAULT_MODEL = "qwen2.5-coder:14b"
DEFAULT_OLLAMA_URL = "http://10.11.2.174:11434"
DEFAULT_REPORT = "secrets_report.md"
DEFAULT_SARIF = (
    "../Report_inpam_guacamole_common_js_Sarif_"
    "2026_06_15T07_00_Potential.sarif"
)
MAX_EXPLANATION_WORDS = 50
REQUEST_TIMEOUT = 120

PROMPT_TEMPLATE = """\
You are a security expert. A scanner flagged the code \
snippet below. Decide whether it contains a REAL secret \
(it's not necessarily that word SECRET means real secret, not just its name) \
(password, token, API key, private key) or is a false positive \
(e.g. a variable name, a placeholder or documentation). \
Pay attention to the context of the code and its content. \
For example - \
SUPER_CONNECT_TOKEN_SECRET_URL="/api/v1/authentication/super-connection-token/secret/" \
is not a secret, since it is just naming. While the \
SUPER_CONNECT_TOKEN="403573a46239187605f785df9712c7ee" is the secret. \
If the variable in a code used to contain/store any type of secret, it is not a secret. \
Pay attention to the filepath. Some constractions as: \
PASSWORD : 'PASSWORD' - are not actual secrets, since it's just
src/app/rest/types/Field.js DB fields description file.
The goal it to find an actual secret used in a code. \
Reply with JSON only, no extra text:
{{"is_secret": true or false, "explanation": "at most {word_limit} words"}}

Filepath:
{filepath}

Code snippet:
{snippet}
"""


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Validate SARIF secret findings with a local LLM."
    )
    parser.add_argument("--sarif", default=DEFAULT_SARIF)
    parser.add_argument("--model", default=DEFAULT_MODEL)
    parser.add_argument("--ollama-url", default=DEFAULT_OLLAMA_URL)
    parser.add_argument("--report", default=DEFAULT_REPORT)
    return parser.parse_args()


def make_client(base_url: str) -> OpenAI:
    # Ollama serves the OpenAI-compatible API under /v1 and accepts
    # any non-empty API key.
    return OpenAI(
        base_url=f"{base_url}/v1",
        api_key=os.environ.get("OLLAMA_API_KEY", "ollama"),
        timeout=REQUEST_TIMEOUT,
    )


def check_ollama(client: OpenAI) -> None:
    try:
        client.models.list()
    except APIError as exc:
        raise SystemExit(f"Ollama is not reachable: {exc}")


def load_findings(sarif_path: str) -> list[tuple[str, int]]:
    sarif = load_from_file(sarif_path)
    findings = []
    for result in sarif.runs[0].results:
        location = result.locations[0].physical_location
        uri = location.artifact_location.uri
        code_line = location.region.start_line
        findings.append((uri, code_line))
    return list(dict.fromkeys(findings))


def resolve_source(uri: str) -> str:
    root = Path(__file__).resolve().parent.parent
    return str(root / uri.removeprefix("./"))


def read_snippet(path: str, code_line: int) -> str | None:
    if not linecache.getline(path, code_line).strip():
        return None
    lines = linecache.getlines(path)
    start = max(0, code_line - CONTEXT_LINES - 1)
    return "".join(lines[start : code_line + CONTEXT_LINES])


def limit_words(text: str) -> str:
    words = text.split()
    if len(words) <= MAX_EXPLANATION_WORDS:
        return " ".join(words)
    return " ".join(words[:MAX_EXPLANATION_WORDS]) + " ..."


def parse_verdict(raw: str) -> tuple[str, str]:
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return "unknown", "model replied without valid JSON"
    verdict = "secret" if data.get("is_secret") else "not secret"
    explanation = limit_words(str(data.get("explanation", "")))
    return verdict, explanation


def ask_model(client: OpenAI, model: str, snippet: str, filepath: str) -> tuple[str, str]:
    prompt = PROMPT_TEMPLATE.format(
        word_limit=MAX_EXPLANATION_WORDS,
        snippet=snippet,
        filepath=filepath
    )
    response = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        response_format={"type": "json_object"},
    )
    answer = response.choices[0].message.content or ""
    return parse_verdict(answer)


def collect_row(
    client: OpenAI, model: str, uri: str, code_line: int
) -> tuple[str, int, str, str, str]:
    snippet = read_snippet(uri, code_line)
    if snippet is None:
        return uri, code_line, "not found", "", ""
    try:
        verdict, explanation = ask_model(client, model, snippet, filepath=uri)
    except APIError as exc:
        verdict, explanation = "error", f"Ollama request failed: {exc}"
    return uri, code_line, verdict, snippet, explanation


def md_cell(text: str) -> str:
    cleaned = text.replace("|", "\\|").replace("\n", " ").strip()
    return cleaned or "-"


def write_report(
    rows: list[tuple[str, int, str, str, str]], report_path: str
) -> None:
    lines = [
        "| uri:line | verdict | code snippet | explanation |",
        "| --- | --- | --- | --- |",
    ]
    for uri, code_line, verdict, snippet, explanation in rows:
        lines.append(
            f"| {uri}:{code_line} "
            f"| {verdict} "
            f"| {md_cell(snippet)} "
            f"| {md_cell(explanation)} |"
        )
    Path(report_path).write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    args = parse_args()
    client = make_client(args.ollama_url)
    check_ollama(client)
    findings = load_findings(args.sarif)
    rows = [
        collect_row(client, args.model, uri, code_line)
        for uri, code_line in findings
    ]
    write_report(rows, args.report)
    print(f"Checked {len(rows)} findings -> {args.report}")


if __name__ == "__main__":
    main()
