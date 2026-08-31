# Secret Scanner

A script for validating SARIF reports containing potential secrets using a local LLM model.

## Features

- Analysis of SARIF reports from security scanners
- Local LLM model usage for triangulation of findings
- Markdown report generation with findings classification
- Support for various models via Ollama API

## Installation

### Prerequisites

- Python 3.11+
- Ollama (for local LLM execution)
- Configured API key for LLM

### Installing Dependencies

```bash
cd script
uv sync
```

## Installing Ollama

### Linux/macOS

```bash
curl -fsSL https://ollama.ai/install.sh | sh
```

### Post-Installation

1. Start the Ollama server:
```bash
ollama serve
```

2. Pull the model (default: `qwen2.5-coder:14b`):
```bash
ollama pull qwen2.5-coder:14b # or any other LLM
```

3. Set the API key (required for OpenAI-compatible API):
```bash
export OLLAMA_API_KEY="your-api-key"
```

*Note: Ollama accepts any non-empty API key for operation.*

## Usage

### Basic Execution

```bash
python main.py
```

### With Parameters

```bash
python main.py \
  --sarif ../Report_inpam_guacamole_common_js_Sarif_2026_06_15T07_00_Potential.sarif \
  --model qwen2.5-coder:14b \
  --ollama-url http://localhost:11434 \
  --report secrets_report.md
```

### Parameters

- `--sarif` - path to SARIF file (default: `../Report_inpam_guacamole_common_js_Sarif_2026_06_15T07_00_Potential.sarif`)
- `--model` - Ollama model name (default: `qwen2.5-coder:14b`)
- `--ollama-url` - Ollama server URL (default: `http://localhost:11434`)
- `--report` - output report path (default: `secrets_report.md`)

## Report Format

The script generates a Markdown file with a table containing:

- `uri:line` - location in the codebase
- `verdict` - model verdict (secret/not secret/error)
- `code snippet` - code fragment
- `explanation` - model decision rationale

## How It Works

1. The script loads the SARIF report with secret findings
2. For each finding, it extracts code context
3. It sends the code snippet to the LLM model with a request to determine whether it is an actual secret
4. It receives a verdict and explanation from the model
5. It generates a final report with classification of all findings

## Dependencies

- `openai>=3.6.0` - for working with Ollama's OpenAI-compatible API
- `pysarif>=0.1.0` - for parsing SARIF files

## Example Output

```bash
$ python main.py
Checked 42 findings -> secrets_report.md
```

The result will be saved to `secrets_report.md` with a table of all analyzed findings.
