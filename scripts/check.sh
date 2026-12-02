#!/bin/bash
# Check first-party source without modifying it.
set -euo pipefail

main() {
  local root tool file
  root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
  cd -- "$root"

  if ! git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    printf 'Source checks require a Git working tree.\n' >&2
    return 1
  fi

  local missing=0
  for tool in git uv python3.10 python3.12 shellcheck shfmt; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      printf 'Missing development tool: %s\n' "$tool" >&2
      missing=1
    fi
  done
  if ((missing)); then
    return 1
  fi

  local -a python_files=() shell_files=()
  local file_list
  file_list="$(mktemp)"
  trap 'rm -f -- "$file_list"' EXIT
  if ! git ls-files -z --cached --others --exclude-standard >"$file_list"; then
    rm -f -- "$file_list"
    printf 'Cannot enumerate source files.\n' >&2
    return 1
  fi
  while IFS= read -r -d '' file; do
    [[ -f "$file" ]] || continue
    case "$file" in
      vendor/* | site-packages/* | third_party/* | build/* | dist/* | artifacts/* | tests/fixtures/*)
        continue
        ;;
      *.py)
        python_files+=("$file")
        ;;
      *.sh | *.bash | network-bridge)
        shell_files+=("$file")
        ;;
    esac
  done <"$file_list"
  rm -f -- "$file_list"
  trap - EXIT

  # Verify the committed lock against the canonical registry; developer-local
  # mirror policy may still be used for ordinary downloads.
  UV_DEFAULT_INDEX=https://pypi.org/simple uv lock --check
  if ((${#python_files[@]})); then
    uv run --frozen ruff check --no-cache -- "${python_files[@]}"
    uv run --frozen ruff format --check --no-cache -- "${python_files[@]}"
    for tool in python3.10 python3.12; do
      "$tool" -B -c 'import ast, pathlib, sys; [ast.parse(pathlib.Path(p).read_bytes(), filename=p) for p in sys.argv[1:]]' "${python_files[@]}"
    done
  fi

  for file in "${shell_files[@]}"; do
    bash -n -- "$file"
    shellcheck -- "$file"
    shfmt -ln bash -i 2 -ci -d "$file"
  done

  printf 'Source checks passed. Run the relevant task tests separately.\n'
}

main "$@"
